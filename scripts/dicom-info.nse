description = [[
Fingerprints a DICOM Service Class Provider (SCP) and enumerates its
accepted SOP classes and transfer syntaxes in a single A-ASSOCIATE
negotiation (two for "full" mode), without sending DIMSE messages or
patient data.

Associations are serialized per host to avoid exhausting clinical PACS
association pools. Accepted contexts are summarized by DICOM service
(Verification, Storage, Query/Retrieve, Modality Worklist, MPPS, Storage
Commitment, UPS, and Print) alongside supported transfer syntaxes and a
deduplicated transport/access security summary.

The <code>dicom-info.probe</code> argument selects probe depth:
* <code>basic</code>: Verification SOP class only (minimal fingerprint).
* <code>standard</code> (default): 36 core SOP classes + 8 codec probes.
* <code>full</code>: 81 SOP classes + 16 codec probes.

Use <code>-v</code> for full SOP class and transfer syntax lists, raw
UIDs, and probe details; use <code>-d</code> for rejected SOP classes.
To discover valid AE titles when an allowlist rejects the association,
run <code>dicom-brute</code> first.
]]

---
-- @usage
-- nmap -p 104,4242,11112 --script dicom-info <target>
-- @usage
-- nmap -sV --script dicom-info --script-args dicom-info.probe=full <target>
-- @usage
-- nmap -p 11112 --script dicom-info \
--   --script-args dicom.called_aet=ORTHANC <target>
-- @usage
-- nmap -p 2762 --script dicom-info <target>
--
-- @args dicom-info.probe      Probe depth: "basic", "standard" (default),
--                             or "full".
-- @args dicom-info.called_ae  Called AE Title override (falls back to
--                             dicom.called_aet, then ANY-SCP).
-- @args dicom-info.calling_ae Calling AE Title override (falls back to
--                             dicom.calling_aet, then ECHOSCU).
-- @args dicom-info.timeout    Socket timeout time specification, e.g. "3s"
--                             or "5000ms" (default: 3s).
-- @args dicom-info.max_pdu    Maximum PDU length proposed in A-ASSOCIATE-RQ
--                             (default: 16384).
--
-- @output
-- PORT      STATE SERVICE
-- 11112/tcp open  dicom
-- | dicom-info:
-- |   Implementation: Orthanc 1.12.4
-- |   Max PDU: 16384
-- |   Services:
-- |     Verification: C-ECHO
-- |     Storage: C-STORE (25 SOP classes)
-- |     Query/Retrieve: C-FIND, C-GET, C-MOVE (Study Root)
-- |   Accepted SOP Classes: 32 of 36 (use -v to list all)
-- |   Transfer Syntaxes: 8 accepted (Explicit/Implicit VR LE, Deflate, JPEG,
-- |     JPEG 2000, RLE)
-- |   Security:
-- |     Plaintext transport (no TLS)
-- |     No called-AET restriction (ANY-SCP accepted)
-- |_    Unauthenticated Query/Retrieve and Storage accepted
--
-- @xmloutput
-- <elem key="Implementation">Orthanc 1.12.4</elem>
-- <elem key="Class UID">1.2.826.0.1.3680043.2.1545.1</elem>
-- <elem key="Version">Orthanc 1.12.4</elem>
-- <elem key="Max PDU">16384</elem>
-- <table key="Services">
--   <elem key="Verification">C-ECHO</elem>
--   <elem key="Storage">C-STORE (25 SOP classes)</elem>
--   <elem key="Query/Retrieve">C-FIND, C-GET, C-MOVE (Study Root)</elem>
-- </table>
-- <table key="Accepted SOP Classes">
--   <elem>Verification - Explicit VR Little Endian</elem>
--   <elem>CT Image Storage - Explicit VR Little Endian</elem>
-- </table>
-- <table key="Transfer Syntaxes">
--   <elem>Explicit VR Little Endian</elem>
--   <elem>Implicit VR Little Endian</elem>
-- </table>
-- <table key="Security">
--   <elem>Plaintext transport (no TLS)</elem>
--   <elem>No called-AET restriction (ANY-SCP accepted)</elem>
--   <elem>Unauthenticated Query/Retrieve and Storage accepted</elem>
-- </table>
--
-- @see dicom-ping.nse
-- @see dicom-brute.nse
-- @see dicom-cfind-ls.nse
---

author = {
  "Paulino Calderon <paulino()calderonpale.com>",
  "Tyler M <tmart234()gmail.com>",
  "Nichelle Gilbert <nich.gilbert()gmail.com>",
}
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"default", "discovery", "safe"}

local datetime  = require "datetime"
local dicom     = require "dicom"
local math      = require "math"
local nmap      = require "nmap"
local os        = require "os"
local shortport = require "shortport"
local stdnse    = require "stdnse"
local string    = require "string"
local table     = require "table"

portrule = shortport.port_or_service(
  {104, 2345, 2761, 2762, 4242, 11112}, {"dicom", "dicom-tls"}, "tcp", "open")

-- ---------- Presentation context catalogue ----------

local TS = dicom.TRANSFER_SYNTAX

-- Storage transfer syntax sets per probe depth. Explicit VR LE leads so
-- SCPs that pick in client-preference order report Explicit VR; Implicit VR
-- LE is always included as the universal fallback.
local TS_STORAGE = {
  basic   = { TS.EXPLICIT_LE, TS.IMPLICIT_LE },
  fragile = { TS.EXPLICIT_LE, TS.IMPLICIT_LE },
  standard = {
    TS.EXPLICIT_LE, TS.DEFLATED_LE, TS.JPEG_LOSSLESS,
    TS.JPEG2000_LOSSLESS, TS.JPEG2000, TS.JPEG_BASELINE, TS.RLE,
    TS.IMPLICIT_LE,
  },
  full = {
    TS.EXPLICIT_LE, TS.DEFLATED_LE, TS.EXPLICIT_BE,
    TS.JPEG_LOSSLESS, TS.JPEG_LOSSLESS_NH, TS.JPEG_LS, TS.JPEG_LS_LOSSY,
    TS.JPEG2000_LOSSLESS, TS.JPEG2000, TS.JPEG_BASELINE, TS.JPEG_EXTENDED,
    TS.HTJ2K_LOSSLESS, TS.HTJ2K_LOSSLESS_RPCL, TS.HTJ2K, TS.RLE,
    TS.IMPLICIT_LE,
  },
}

local TS_CMD = { TS.EXPLICIT_LE, TS.IMPLICIT_LE }

local TS_SHORT_NAMES = {
  [TS.IMPLICIT_LE]         = "Implicit VR LE",
  [TS.EXPLICIT_LE]         = "Explicit VR LE",
  [TS.EXPLICIT_BE]         = "Explicit VR BE",
  [TS.DEFLATED_LE]         = "Deflate",
  [TS.JPEG_BASELINE]       = "JPEG Baseline",
  [TS.JPEG_EXTENDED]       = "JPEG Extended",
  [TS.JPEG_LOSSLESS_NH]    = "JPEG Lossless (P14)",
  [TS.JPEG_LOSSLESS]       = "JPEG Lossless",
  [TS.JPEG_LS]             = "JPEG-LS Lossless",
  [TS.JPEG_LS_LOSSY]       = "JPEG-LS Lossy",
  [TS.JPEG2000_LOSSLESS]   = "JPEG 2000 Lossless",
  [TS.JPEG2000]            = "JPEG 2000",
  [TS.RLE]                 = "RLE",
  [TS.HTJ2K_LOSSLESS]      = "HTJ2K Lossless",
  [TS.HTJ2K_LOSSLESS_RPCL] = "HTJ2K Lossless RPCL",
  [TS.HTJ2K]               = "HTJ2K",
}

local TS_FAMILIES = {
  [TS.DEFLATED_LE]         = "Deflate",
  [TS.EXPLICIT_BE]         = "Explicit VR BE",
  [TS.JPEG_BASELINE]       = "JPEG",
  [TS.JPEG_EXTENDED]       = "JPEG",
  [TS.JPEG_LOSSLESS_NH]    = "JPEG",
  [TS.JPEG_LOSSLESS]       = "JPEG",
  [TS.JPEG_LS]             = "JPEG-LS",
  [TS.JPEG_LS_LOSSY]       = "JPEG-LS",
  [TS.JPEG2000_LOSSLESS]   = "JPEG 2000",
  [TS.JPEG2000]            = "JPEG 2000",
  [TS.HTJ2K_LOSSLESS]      = "HTJ2K",
  [TS.HTJ2K_LOSSLESS_RPCL] = "HTJ2K",
  [TS.HTJ2K]               = "HTJ2K",
  [TS.RLE]                 = "RLE",
}

local TS_FAMILY_ORDER = {
  "Explicit VR BE", "Deflate", "JPEG", "JPEG-LS", "JPEG 2000", "HTJ2K", "RLE",
}

-- Curated SOP class catalogue: { uid_or_suffix, name, is_storage, is_ext }.
-- Storage entries (is_storage = true) expand under STORAGE_UID_PREFIX.
local STORAGE_UID_PREFIX = "1.2.840.10008.5.1.4.1.1."
local CATALOGUE_RAW = {
  -- Verification (core)
  {"1.2.840.10008.1.1", "Verification", false, false},

  -- Storage (core)
  {"2",        "CT Image Storage", true, false},
  {"2.1",      "Enhanced CT Image Storage", true, false},
  {"4",        "MR Image Storage", true, false},
  {"4.1",      "Enhanced MR Image Storage", true, false},
  {"6.1",      "Ultrasound Image Storage", true, false},
  {"3.1",      "Ultrasound Multi-frame Image Storage", true, false},
  {"1",        "Computed Radiography Image Storage", true, false},
  {"1.1",      "Digital X-Ray Image Storage - For Presentation", true, false},
  {"1.1.1",    "Digital X-Ray Image Storage - For Processing", true, false},
  {"1.2",      "Digital Mammography X-Ray Image Storage - For Presentation",
               true, false},
  {"1.2.1",    "Digital Mammography X-Ray Image Storage - For Processing",
               true, false},
  {"12.1",     "X-Ray Angiographic Image Storage", true, false},
  {"12.1.1",   "Enhanced X-Ray Angiographic Image Storage", true, false},
  {"12.2",     "X-Ray Radiofluoroscopic Image Storage", true, false},
  {"12.2.1",   "Enhanced X-Ray Radiofluoroscopic Image Storage", true, false},
  {"20",       "Nuclear Medicine Image Storage", true, false},
  {"128",      "Positron Emission Tomography Image Storage", true, false},
  {"130",      "Enhanced PET Image Storage", true, false},
  {"77.1.1",   "VL Endoscopic Image Storage", true, false},
  {"77.1.1.1", "Video Endoscopic Image Storage", true, false},
  {"7",        "Secondary Capture Image Storage", true, false},
  {"104.1",    "Encapsulated PDF Storage", true, false},
  {"88.11",    "Basic Text SR Storage", true, false},
  {"88.33",    "Comprehensive SR Storage", true, false},
  {"11.1",     "Grayscale Softcopy Presentation State Storage", true, false},

  -- Storage (extended, full probe only)
  {"6.2",      "Enhanced US Volume Storage", true, true},
  {"6",        "Ultrasound Image Storage (Retired)", true, true},
  {"3",        "Ultrasound Multi-frame Image Storage (Retired)", true, true},
  {"1.3",      "Digital Intra-Oral X-Ray Image Storage - For Presentation",
               true, true},
  {"13.1.3",   "Breast Tomosynthesis Image Storage", true, true},
  {"13.1.1",   "X-Ray 3D Angiographic Image Storage", true, true},
  {"13.1.2",   "X-Ray 3D Craniofacial Image Storage", true, true},
  {"128.1",    "Legacy Converted Enhanced PET Image Storage", true, true},
  {"7.1",      "Multi-frame Single Bit SC Image Storage", true, true},
  {"7.2",      "Multi-frame Grayscale Byte SC Image Storage", true, true},
  {"7.3",      "Multi-frame Grayscale Word SC Image Storage", true, true},
  {"7.4",      "Multi-frame True Color SC Image Storage", true, true},
  {"88.22",    "Enhanced SR Storage", true, true},
  {"88.34",    "Comprehensive 3D SR Storage", true, true},
  {"88.59",    "Key Object Selection Document Storage", true, true},
  {"11.2",     "Color Softcopy Presentation State Storage", true, true},
  {"66.1",     "Spatial Registration Storage", true, true},
  {"66.4",     "Segmentation Storage", true, true},
  {"66.5",     "Surface Segmentation Storage", true, true},
  {"30",       "Parametric Map Storage", true, true},
  {"66",       "Raw Data Storage", true, true},
  {"77.1.2",   "VL Microscopic Image Storage", true, true},
  {"77.1.4",   "VL Photographic Image Storage", true, true},
  {"77.1.6",   "VL Whole Slide Microscopy Image Storage", true, true},
  {"77.1.5.1", "Ophthalmic Photography 8 Bit Image Storage", true, true},
  {"77.1.5.2", "Ophthalmic Photography 16 Bit Image Storage", true, true},
  {"77.1.5.4", "Ophthalmic Tomography Image Storage", true, true},
  {"9.1.1",    "12-lead ECG Waveform Storage", true, true},
  {"9.1.2",    "General ECG Waveform Storage", true, true},
  {"9.1.3",    "Ambulatory ECG Waveform Storage", true, true},
  {"9.2.1",    "Hemodynamic Waveform Storage", true, true},
  {"481.1",    "RT Image Storage", true, true},
  {"481.2",    "RT Dose Storage", true, true},
  {"481.3",    "RT Structure Set Storage", true, true},
  {"481.5",    "RT Plan Storage", true, true},
  {"481.8",    "RT Ion Plan Storage", true, true},
  {"104.2",    "Encapsulated CDA Storage", true, true},
  {"104.3",    "Encapsulated STL Storage", true, true},
  {"68.1",     "Surface Scan Mesh Storage", true, true},

  -- Worklist and Query/Retrieve
  {"1.2.840.10008.5.1.4.31",      "Modality Worklist Information Model - FIND",
                                  false, false},
  {"1.2.840.10008.5.1.4.1.2.1.1", "Patient Root Query/Retrieve - FIND",
                                  false, false},
  {"1.2.840.10008.5.1.4.1.2.1.2", "Patient Root Query/Retrieve - MOVE",
                                  false, false},
  {"1.2.840.10008.5.1.4.1.2.1.3", "Patient Root Query/Retrieve - GET",
                                  false, false},
  {"1.2.840.10008.5.1.4.1.2.2.1", "Study Root Query/Retrieve - FIND",
                                  false, false},
  {"1.2.840.10008.5.1.4.1.2.2.2", "Study Root Query/Retrieve - MOVE",
                                  false, false},
  {"1.2.840.10008.5.1.4.1.2.2.3", "Study Root Query/Retrieve - GET",
                                  false, false},
  {"1.2.840.10008.5.1.4.1.2.3.1",
   "Patient/Study Only Query/Retrieve - FIND (Retired)", false, true},
  {"1.2.840.10008.5.1.4.1.2.3.2",
   "Patient/Study Only Query/Retrieve - MOVE (Retired)", false, true},

  -- Workflow and Print
  {"1.2.840.10008.1.20.1",       "Storage Commitment Push Model", false, false},
  {"1.2.840.10008.3.1.2.3.3",    "Modality Performed Procedure Step",
                                 false, false},
  {"1.2.840.10008.5.1.4.34.6.1", "Unified Procedure Step - Push", false, true},
  {"1.2.840.10008.5.1.4.34.6.2", "Unified Procedure Step - Watch", false, true},
  {"1.2.840.10008.5.1.4.34.6.3", "Unified Procedure Step - Pull", false, true},
  {"1.2.840.10008.5.1.1.9",      "Basic Grayscale Print Management Meta",
                                 false, false},
  {"1.2.840.10008.5.1.1.18",     "Basic Color Print Management Meta",
                                 false, true},
}

local CATALOGUE = {}
for i, row in ipairs(CATALOGUE_RAW) do
  local uid = row[3] and (STORAGE_UID_PREFIX .. row[1]) or row[1]
  CATALOGUE[i] = {
    uid   = uid,
    name  = row[2],
    kind  = row[3] and "storage" or "cmd",
    depth = row[4] and "ext" or "core",
  }
end

-- Build presentation contexts for a probe depth, plus parallel catalogue
-- entries. Standard and full depths append one single-syntax context per
-- candidate codec against CT Image Storage to enumerate all codecs at once.
local function build_pcs(depth)
  if depth == "basic" then
    local e = CATALOGUE[1]
    return { { abstract_syntax = e.uid, transfer_syntaxes = TS_CMD } }, { e }
  end
  local pcs, entries = {}, {}
  for _, e in ipairs(CATALOGUE) do
    if e.depth == "core" or depth == "full" then
      local ts = (e.kind == "storage") and TS_STORAGE[depth] or TS_CMD
      pcs[#pcs + 1] = { abstract_syntax = e.uid, transfer_syntaxes = ts }
      entries[#entries + 1] = e
    end
  end
  if depth == "standard" or depth == "full" then
    for _, ts_uid in ipairs(TS_STORAGE[depth]) do
      pcs[#pcs + 1] = {
        abstract_syntax   = dicom.SOP_CLASS.CT_IMAGE_STORAGE,
        transfer_syntaxes = { ts_uid },
      }
      entries[#entries + 1] = { is_ts_probe = true, ts_uid = ts_uid }
    end
  end
  return pcs, entries
end

-- ---------- Service classification ----------

local SERVICE_ORDER = {
  { key = "verification",       label = "Verification" },
  { key = "storage",            label = "Storage" },
  { key = "qr",                 label = "Query/Retrieve" },
  { key = "modality_worklist",  label = "Modality Worklist" },
  { key = "mpps",               label = "MPPS" },
  { key = "storage_commitment", label = "Storage Commitment" },
  { key = "ups",                label = "UPS" },
  { key = "print",              label = "Print" },
}

local PRINT_META_OPS = {
  "N-ACTION", "N-CREATE", "N-DELETE", "N-EVENT-REPORT", "N-GET", "N-SET",
}

local DIMSE_BY_UID = {
  ["1.2.840.10008.1.1"] = {
    service = "verification", ops = {"C-ECHO"},
  },
  ["1.2.840.10008.5.1.4.31"] = {
    service = "modality_worklist", ops = {"C-FIND"},
  },
  ["1.2.840.10008.1.20.1"] = {
    service = "storage_commitment", ops = {"N-ACTION", "N-EVENT-REPORT"},
  },
  ["1.2.840.10008.3.1.2.3.3"] = {
    service = "mpps", ops = {"N-CREATE", "N-SET"},
  },
  ["1.2.840.10008.5.1.4.34.6.1"] = {
    service = "ups", label = "Push", ops = {"N-ACTION", "N-CREATE", "N-GET"},
  },
  ["1.2.840.10008.5.1.4.34.6.2"] = {
    service = "ups", label = "Watch", ops = {"C-FIND", "N-ACTION", "N-GET"},
  },
  ["1.2.840.10008.5.1.4.34.6.3"] = {
    service = "ups", label = "Pull",
    ops = {"C-FIND", "N-ACTION", "N-GET", "N-SET"},
  },
  ["1.2.840.10008.5.1.1.9"] = {
    service = "print", label = "Basic Grayscale", ops = PRINT_META_OPS,
  },
  ["1.2.840.10008.5.1.1.18"] = {
    service = "print", label = "Basic Color", ops = PRINT_META_OPS,
  },
}

local QR_UID_PREFIX = "1.2.840.10008.5.1.4.1.2."
local QR_OPS = { ["1"] = "C-FIND", ["2"] = "C-MOVE", ["3"] = "C-GET" }
local QR_MODELS = {
  ["1.2.840.10008.5.1.4.1.2.1"] = "Patient Root",
  ["1.2.840.10008.5.1.4.1.2.2"] = "Study Root",
  ["1.2.840.10008.5.1.4.1.2.3"] = "Patient/Study Only",
}

local function classify(uid)
  local d = DIMSE_BY_UID[uid]
  if d then return d.service, d.ops, d.label end
  if uid:sub(1, #STORAGE_UID_PREFIX) == STORAGE_UID_PREFIX then
    return "storage", {"C-STORE"}, nil
  end
  if uid:sub(1, #QR_UID_PREFIX) == QR_UID_PREFIX then
    local model, tail = uid:match("^(.*)%.(%d)$")
    local label, op = QR_MODELS[model], QR_OPS[tail]
    if label and op then return "qr", {op}, label end
  end
  return nil
end

local function sorted_keys(set)
  local list = {}
  for k in pairs(set) do list[#list + 1] = k end
  table.sort(list)
  return list
end

local function summarize_services(pc_results, entries)
  local out = {}
  for i, r in ipairs(pc_results) do
    if not (entries[i] and entries[i].is_ts_probe) then
      local svc, ops, label = classify(r.abstract_syntax)
      if svc and r.result ~= nil then
        local s = out[svc] or { accepted = false, sop_classes = 0, ops = {} }
        out[svc] = s
        if r.result == 0 then
          s.accepted = true
          s.sop_classes = s.sop_classes + 1
          for _, op in ipairs(ops) do
            s.ops[op] = s.ops[op] or {}
            if label then s.ops[op][label] = true end
          end
        end
      end
    end
  end
  for _, s in pairs(out) do
    for op, labels in pairs(s.ops) do s.ops[op] = sorted_keys(labels) end
  end
  return out
end

local function service_line(key, s)
  if not s then return "not probed" end
  if not s.accepted then return "no" end
  if key == "storage" then
    return string.format("C-STORE (%d SOP class%s)",
      s.sop_classes, s.sop_classes == 1 and "" or "es")
  end
  local groups, order = {}, {}
  for _, op in ipairs(sorted_keys(s.ops)) do
    local labels = table.concat(s.ops[op], ", ")
    if not groups[labels] then
      groups[labels] = {}
      order[#order + 1] = labels
    end
    table.insert(groups[labels], op)
  end
  local parts = {}
  for _, labels in ipairs(order) do
    local part = table.concat(groups[labels], ", ")
    if labels ~= "" then part = part .. " (" .. labels .. ")" end
    parts[#parts + 1] = part
  end
  return table.concat(parts, "; ")
end

-- Compact one-line Transfer Syntaxes summary for default text output.
local function summarize_transfer_syntaxes(ts_uid_set)
  local uids = sorted_keys(ts_uid_set)
  local count = #uids
  if count == 0 then return nil end

  if count <= 4 then
    local short_list = {}
    for _, uid in ipairs(uids) do
      short_list[#short_list + 1] = TS_SHORT_NAMES[uid]
          or dicom.TRANSFER_SYNTAX_NAMES[uid] or uid
    end
    table.sort(short_list)
    return table.concat(short_list, ", ")
  end

  local parts = {}
  local has_exp = ts_uid_set[TS.EXPLICIT_LE]
  local has_imp = ts_uid_set[TS.IMPLICIT_LE]
  if has_exp and has_imp then
    parts[#parts + 1] = "Explicit/Implicit VR LE"
  elseif has_exp then
    parts[#parts + 1] = "Explicit VR LE"
  elseif has_imp then
    parts[#parts + 1] = "Implicit VR LE"
  end

  local seen_fam, extras = {}, {}
  for _, uid in ipairs(uids) do
    if uid ~= TS.EXPLICIT_LE and uid ~= TS.IMPLICIT_LE then
      local fam = TS_FAMILIES[uid]
      if fam then
        seen_fam[fam] = true
      else
        extras[#extras + 1] = TS_SHORT_NAMES[uid] or uid
      end
    end
  end
  for _, fam in ipairs(TS_FAMILY_ORDER) do
    if seen_fam[fam] then parts[#parts + 1] = fam end
  end
  table.sort(extras)
  for _, x in ipairs(extras) do parts[#parts + 1] = x end

  return string.format("%d accepted (%s)", count, table.concat(parts, ", "))
end

-- ---------- Security & TLS helpers ----------

local function cert_date(d)
  if type(d) == "table" then return datetime.format_timestamp(d) end
  return tostring(d)
end

-- Normalize DN tables before comparing so unmapped OID table keys
-- ({1,2,840,...} from nse_ssl_cert.cc) compare by value, not reference.
local function normalize_dn(dn)
  local norm, n = {}, 0
  for k, v in pairs(dn) do
    local key = type(k) == "table" and table.concat(k, ".") or tostring(k)
    norm[key] = tostring(v)
    n = n + 1
  end
  return norm, n
end

local function dn_equal(a, b)
  if type(a) ~= "table" or type(b) ~= "table" then return false end
  local na, ca = normalize_dn(a)
  local nb, cb = normalize_dn(b)
  if ca == 0 or ca ~= cb then return false end
  for k, v in pairs(na) do
    if nb[k] ~= v then return false end
  end
  return true
end

local function cert_findings(cert, out)
  if cert.pubkey and cert.pubkey.bits then
    local ktype = tostring(cert.pubkey.type or ""):lower()
    if (ktype == "rsa" or ktype == "dsa") and cert.pubkey.bits < 2048 then
      out[#out + 1] = string.format(
        "Weak TLS %s key (%d-bit < 2048-bit)",
        ktype:upper(), cert.pubkey.bits)
    elseif ktype == "ec" and cert.pubkey.bits < 224 then
      out[#out + 1] = string.format(
        "Weak TLS EC key (%d-bit < 224-bit)", cert.pubkey.bits)
    end
  end
  if cert.sig_algorithm then
    local low = tostring(cert.sig_algorithm):lower()
    if low:find("sha1", 1, true) or low:find("md5", 1, true) then
      out[#out + 1] = "Weak TLS signature algorithm (SHA-1/MD5)"
    end
  end
  if cert.validity then
    local now = os.time()
    if type(cert.validity.notAfter) == "table" then
      local ok_ts, exp = pcall(
        datetime.date_to_timestamp, cert.validity.notAfter, 0)
      if ok_ts and type(exp) == "number" and exp < now then
        out[#out + 1] = "Expired TLS certificate (notAfter: "
          .. cert_date(cert.validity.notAfter) .. ")"
      end
    end
    if type(cert.validity.notBefore) == "table" then
      local ok_ts, nb = pcall(
        datetime.date_to_timestamp, cert.validity.notBefore, 0)
      if ok_ts and type(nb) == "number" and nb > now then
        out[#out + 1] = "TLS certificate not yet valid (notBefore: "
          .. cert_date(cert.validity.notBefore) .. ")"
      end
    end
  end
  if dn_equal(cert.subject, cert.issuer) then
    out[#out + 1] = "Self-signed TLS certificate"
  end
end

-- Single deduplicated Security list derived from the association alone.
local function security_lines(services, called_aet, info, aet_reject)
  local lines = {}
  if info.tls then
    lines[#lines + 1] = "DICOM over TLS (no mutual TLS / client cert)"
    if info.cert then cert_findings(info.cert, lines) end
  else
    lines[#lines + 1] = "Plaintext transport (no TLS)"
  end

  if aet_reject then
    if next(aet_reject.gated) then
      local field = (aet_reject.reason == 3) and "Calling-AET"
          or (aet_reject.reason == 7) and "Called-AET" or "AE-title"
      local gated_label = aet_reject.gated.storage
          and "non-Verification services" or "Q/R + MWL"
      local open_labels = {}
      for _, spec in ipairs(SERVICE_ORDER) do
        if services[spec.key] and services[spec.key].accepted then
          open_labels[#open_labels + 1] = spec.label
        end
      end
      local open_str = (#open_labels > 0)
          and (table.concat(open_labels, "/") .. " open") or "none open"
      lines[#lines + 1] = string.format(
          "Partial AE-title restriction (%s enforced %s; %s)",
          gated_label, field, open_str)
    end
  elseif not called_aet or called_aet == "" or called_aet == "ANY-SCP" then
    lines[#lines + 1] = "No called-AET restriction (ANY-SCP accepted)"
  end

  local has_qr = services.qr and services.qr.accepted
  local has_st = services.storage and services.storage.accepted
  if has_qr and has_st then
    lines[#lines + 1] = "Unauthenticated Query/Retrieve and Storage accepted"
  elseif has_qr then
    lines[#lines + 1] = "Unauthenticated Query/Retrieve accepted"
  elseif has_st then
    lines[#lines + 1] = "Unauthenticated Storage accepted"
  end
  return lines
end

-- ---------- Fallback & recovery helpers ----------

local PROBE_DEPTHS = { basic = true, standard = true, full = true }
local DEBUG_RESULT_ORDER = {1, 3, 4, 2}

local REJECT_HINTS = {
  [1] = {
    [3] = "Calling-AET not recognized - try dicom.calling_aet=<AET>",
    [7] = "Called-AET not recognized - try dicom.called_aet=<AET>",
  },
  [2] = { [2] = "Protocol version mismatch" },
  [3] = {
    [1] = "SCP busy (association pool full) after retries - rescan later",
    [2] = "SCP busy (association pool full) after retries - rescan later",
  },
}

local function mark_dicom_service(host, port, tls, confirmed)
  if tls == nil then tls = dicom.tls_enabled(port) end
  if not confirmed then
    local cur = port.version and port.version.name
    if cur and cur ~= "" and cur ~= "unknown"
        and cur ~= "dicom" and cur ~= "dicom-tls" then
      return
    end
  end
  port.version.name = tls and "dicom-tls" or "dicom"
  nmap.set_port_version(host, port)
end

local function is_aet_reject(err)
  return type(err) == "table" and err.source == 1
      and (err.reason == 3 or err.reason == 7)
end

local function merge_opts(base, extra)
  local out = {}
  for k, v in pairs(base or {}) do out[k] = v end
  for k, v in pairs(extra or {}) do out[k] = v end
  return out
end

local VERIFICATION_CANARY = {
  { abstract_syntax = dicom.SOP_CLASS.VERIFICATION,
    transfer_syntaxes = TS_CMD },
}

-- Probe with a ~200 B Verification canary first on AET reject (stopping at
-- 2 associations on global allowlists), then retry non-Q/R contexts and fall
-- back to the canary result for Echo-only SCPs (<= 3 associations total).
local function retry_aet_gated(host, port, calling_ae, called_ae, pcs,
    pc_results, info, initial_err, opts, canary)
  if #pcs <= 1 then return false end
  local non_qr_pcs, non_qr_idx, qr_count, verify_idx = {}, {}, 0, nil
  for i, pc in ipairs(pcs) do
    if not (pc_results and pc_results[i] and pc_results[i].result ~= nil) then
      local svc = classify(pc.abstract_syntax)
      if svc == "verification" and not verify_idx then verify_idx = i end
      if svc == "qr" or svc == "modality_worklist" then
        qr_count = qr_count + 1
      else
        non_qr_pcs[#non_qr_pcs + 1] = pc
        non_qr_idx[#non_qr_idx + 1] = i
      end
    end
  end
  if #non_qr_pcs == 0 then return false end

  local extra_assocs = 0
  if not info then
    if not canary then
      local cok, _, cresults, cinfo = dicom.associate_extended(
          host, port, calling_ae, called_ae, VERIFICATION_CANARY, opts)
      if not cok then return false end
      canary, extra_assocs = { results = cresults, info = cinfo }, 1
    end
    if not verify_idx then return false end
  elseif qr_count == 0 then
    return false
  end

  local ok2, err2, sub_results, sub_info = false, nil, nil, nil
  if qr_count > 0 and (#non_qr_pcs > 1 or info) then
    stdnse.debug1(
        "Partial AET gate suspected; retrying %d non-Q/R contexts", #non_qr_pcs)
    ok2, err2, sub_results, sub_info = dicom.associate_extended(
        host, port, calling_ae, called_ae, non_qr_pcs, opts)
    if not ok2 then extra_assocs = extra_assocs + 1 end
  end

  if not ok2 and not canary then return false end

  pc_results = pc_results or {}
  for i, pc in ipairs(pcs) do
    pc_results[i] = pc_results[i] or {
      abstract_syntax   = pc.abstract_syntax,
      transfer_syntaxes = pc.transfer_syntaxes,
    }
  end

  local non_aet_fallback = false
  if ok2 then
    for k, orig_i in ipairs(non_qr_idx) do
      pc_results[orig_i] = sub_results[k]
    end
    if info then
      info.associations = info.associations + 1 + sub_info.associations
      info.associations_planned = info.associations
          + (sub_info.associations_planned - sub_info.associations)
      info.errors = sub_info.errors
    else
      sub_info.associations = 1 + extra_assocs + sub_info.associations
      sub_info.associations_planned =
          1 + extra_assocs + sub_info.associations_planned
      info = sub_info
    end
  else
    -- Non-Q/R retry also rejected (Echo-only SCP): keep Verification canary.
    stdnse.debug1("Non-Q/R retry failed; keeping Verification canary")
    pc_results[verify_idx] = canary.results[1]
    info = canary.info
    info.associations = 1 + extra_assocs
    info.associations_planned = 1 + extra_assocs
    if err2 and not is_aet_reject(err2) then
      non_aet_fallback = true
      local emsg = type(err2) == "table"
          and (err2.reason_text or err2.err or "rejected") or tostring(err2)
      info.errors = { "non-Q/R retry failed: " .. emsg }
    end
  end

  local gated = {}
  if not non_aet_fallback then
    for i, pc in ipairs(pcs) do
      if pc_results[i].result == nil then
        local svc = classify(pc.abstract_syntax)
        if svc then gated[svc] = true end
      end
    end
  end
  local rj = {
    reason      = initial_err and initial_err.reason or 3,
    reason_text = initial_err and initial_err.reason_text
        or "calling-AE-title-not-recognized",
    gated       = gated,
  }
  return true, pc_results, info, rj
end

-- Step down to 4 KB / 16-PC batches if a fragile legacy SCP aborts, resets,
-- or rejects a multi-KB proposal while still accepting a Verification canary.
local function retry_fragile(host, port, calling_ae, called_ae, err, opts)
  local eligible
  if type(err) == "table" then
    eligible = (err.source == 1 or err.source == 2) and err.reason == 1
  else
    local s = tostring(err or "")
    eligible = (s:find("A%-ABORT") ~= nil)
        or (s:find("CONNECTION_RESET") ~= nil)
  end
  if not eligible then return false end

  local cok, _, cresults, cinfo = dicom.associate_extended(host, port,
      calling_ae, called_ae, VERIFICATION_CANARY,
      merge_opts(opts, { no_cache = true }))
  if not cok then return false end

  stdnse.debug1("Verification canary succeeded; stepping down to fragile")
  local bpcs, bentries = build_pcs("fragile")
  local fopts = merge_opts(opts, { max_pcs = 16, max_rq_bytes = 4096 })
  local bok, berr, bresults, binfo = dicom.associate_extended(
      host, port, calling_ae, called_ae, bpcs, fopts)
  local aet_rj = nil
  if not bok and is_aet_reject(berr) then
    bok, bresults, binfo, aet_rj = retry_aet_gated(host, port, calling_ae,
        called_ae, bpcs, nil, nil, berr, fopts,
        { results = cresults, info = cinfo })
  end
  if not bok then return false end
  binfo.associations = binfo.associations + 2
  binfo.associations_planned = binfo.associations_planned + 2
  return true, bpcs, bentries, bresults, binfo, aet_rj, fopts
end

-- Format human-readable output matching stdnse.output_table() indentation
-- while keeping XML element/table types stable across verbosity levels.
local function append_list(lines, title, items)
  lines[#lines + 1] = "  " .. title .. ":"
  for _, v in ipairs(items) do
    lines[#lines + 1] = "    " .. v
  end
end

-- ---------- action ----------

action = function(host, port)
  local probe = (stdnse.get_script_args(SCRIPT_NAME .. ".probe")
      or "standard"):lower()
  if not PROBE_DEPTHS[probe] then
    stdnse.debug1("Unknown probe depth %q, using 'standard'", probe)
    probe = "standard"
  end

  local called_ae = stdnse.get_script_args(SCRIPT_NAME .. ".called_ae")
      or stdnse.get_script_args("dicom.called_aet")
  local calling_ae = stdnse.get_script_args(SCRIPT_NAME .. ".calling_ae")
      or stdnse.get_script_args("dicom.calling_aet")

  local timeout_s
  local timeout_arg = stdnse.get_script_args(SCRIPT_NAME .. ".timeout")
  if timeout_arg ~= nil then
    local parsed, terr = stdnse.parse_timespec(tostring(timeout_arg))
    if parsed and parsed > 0 then
      timeout_s = parsed
    else
      stdnse.debug1("Invalid timeout %q (%s); using default",
          tostring(timeout_arg), tostring(terr))
    end
  end

  local max_pdu = tonumber(stdnse.get_script_args(SCRIPT_NAME .. ".max_pdu"))
  if max_pdu and max_pdu < 0 then max_pdu = nil end

  local base_opts = nil
  if timeout_s or max_pdu then
    base_opts = {
      timeout_ms = timeout_s and math.floor(timeout_s * 1000) or nil,
      max_pdu    = max_pdu and math.floor(max_pdu) or nil,
    }
  end

  local pcs, entries = build_pcs(probe)
  stdnse.debug1("probe=%s, proposing %d presentation contexts", probe, #pcs)

  local is_tls = dicom.tls_enabled(port)
  local active_opts = base_opts
  local ok, err, pc_results, info = dicom.associate_extended(
      host, port, calling_ae, called_ae, pcs, active_opts)
  local aet_reject, downgraded_from = nil, nil

  -- Auto-upgrade to TLS if plaintext received a TLS alert/handshake record.
  local allow_fragile = (probe ~= "basic")
  if not ok and type(err) ~= "table" and not is_tls
      and stdnse.get_script_args("dicom.tls") == nil
      and info and (info.pdu_type == 21 or info.pdu_type == 22) then
    local tls_opts = merge_opts(base_opts, { tls = true })
    local tok, terr, tresults, tinfo = dicom.associate_extended(
        host, port, calling_ae, called_ae, pcs, tls_opts)
    if tok then
      ok, pc_results, info, is_tls, active_opts =
          true, tresults, tinfo, true, tls_opts
    elseif type(terr) == "table" or (tinfo and tinfo.mtls)
        or (allow_fragile and tostring(terr or ""):find("A%-ABORT")) then
      err, info, is_tls, active_opts = terr, tinfo, true, tls_opts
      allow_fragile = allow_fragile and not (tinfo and tinfo.mtls)
    end
  end

  if not ok then
    if is_aet_reject(err) then
      local recovered, r_res, r_info, r_rj = retry_aet_gated(
          host, port, calling_ae, called_ae, pcs, nil, nil, err, active_opts)
      if recovered then
        ok, pc_results, info, aet_reject = true, r_res, r_info, r_rj
      end
    elseif allow_fragile then
      local recovered, bpcs, bentries, bresults, binfo, brj, fopts =
          retry_fragile(host, port, calling_ae, called_ae, err, active_opts)
      if recovered then
        ok, downgraded_from, active_opts = true, probe, fopts
        probe, pcs, entries, pc_results, info, aet_reject =
            "fragile", bpcs, bentries, bresults, binfo, brj
      end
    end
  end

  -- Handle Q/R-gated AET rejects on follow-up batches (e.g. full batch 2).
  if ok and info.errors then
    for _, msg in ipairs(info.errors) do
      if msg:find("AE%-title%-not%-recognized") then
        local rj = {
          reason = msg:find("calling%-AE%-title%-not%-recognized") and 3 or 7,
          reason_text = msg:match("([%w-]+%-AE%-title%-not%-recognized)"),
        }
        local recovered, new_results, new_info, new_rj = retry_aet_gated(
            host, port, calling_ae, called_ae, pcs, pc_results, info, rj,
            active_opts)
        if recovered then
          pc_results, info, aet_reject = new_results, new_info, new_rj
        end
        break
      end
    end
  end

  local out = stdnse.output_table()
  if not ok then
    if type(err) ~= "table" then
      stdnse.debug1("Association failed: %s", err)
      if info and info.mtls then
        out["Status"] = "TLS endpoint detected, but DICOM association failed."
        out["TLS Hint"] = "Server likely requires Mutual TLS (mTLS) "
            .. "with valid client certificates."
        out["Error"] = tostring(err or "")
        mark_dicom_service(host, port, true, false)
        return out
      end
      return nil
    end
    out["Status"] = string.format("Association rejected (%s / %s / %s)",
        err.result_text or "?", err.source_text or "?", err.reason_text or "?")
    out["Hint"] = REJECT_HINTS[err.source]
        and REJECT_HINTS[err.source][err.reason]
    mark_dicom_service(host, port, is_tls, true)
    return out
  end

  -- Implementation identification and service version reporting.
  local verbose = nmap.verbosity() > 1
  local _, vendor, clean_version, device_vendor =
      dicom.resolve_vendor_info(info.impl_version, info.impl_uid)
  if vendor then
    port.version.product = vendor
    if clean_version then port.version.version = clean_version end
  elseif device_vendor then
    port.version.product = device_vendor
    if clean_version then port.version.version = clean_version end
  end
  if vendor and device_vendor then
    port.version.extrainfo = "Device: " .. device_vendor
  end
  mark_dicom_service(host, port, info.tls, true)

  local impl_str
  if vendor then
    impl_str = vendor .. (clean_version and (" " .. clean_version) or "")
    if device_vendor then
      impl_str = impl_str .. " (device: " .. device_vendor .. ")"
    end
  elseif device_vendor then
    impl_str = device_vendor
        .. (clean_version and (" " .. clean_version) or "")
  else
    impl_str = info.impl_version or "Unknown"
  end

  local accepted, rejected = {}, {}
  local accepted_ts_uids, accepted_ts_names, rejected_ts = {}, {}, {}
  local sop_count, ts_probe_count = 0, 0
  local ct_supported, fallback_storage_uid = false, nil

  for i, r in ipairs(pc_results) do
    local entry = entries[i]
    if entry.is_ts_probe then
      ts_probe_count = ts_probe_count + 1
      local ts_label = dicom.TRANSFER_SYNTAX_NAMES[entry.ts_uid] or entry.ts_uid
      if r.result == 0 then
        accepted_ts_uids[entry.ts_uid] = true
        accepted_ts_names[ts_label] = true
      elseif r.result ~= nil and r.result ~= 3 then
        rejected_ts[#rejected_ts + 1] = ts_label
      end
    else
      sop_count = sop_count + 1
      local name = entry.name
      if r.result == 0 then
        local ts_label = dicom.TRANSFER_SYNTAX_NAMES[r.accepted_ts]
            or r.accepted_ts or "(unknown TS)"
        accepted[#accepted + 1] = string.format("%s - %s", name, ts_label)
        if r.accepted_ts then
          accepted_ts_uids[r.accepted_ts] = true
          accepted_ts_names[ts_label] = true
        end
        if r.abstract_syntax == dicom.SOP_CLASS.CT_IMAGE_STORAGE then
          ct_supported = true
        elseif entry.kind == "storage" and not fallback_storage_uid then
          fallback_storage_uid = r.abstract_syntax
        end
      elseif r.result ~= nil then
        local code = dicom.PC_RESULT_NAMES[r.result] and r.result or "unknown"
        rejected[code] = rejected[code] or {}
        table.insert(rejected[code], name)
      end
    end
  end

  -- Fallback codec probe when CT Image Storage was rejected (e.g. MR-only).
  if (probe == "standard" or probe == "full")
      and not ct_supported and fallback_storage_uid then
    local ts_pcs = {}
    for _, ts_uid in ipairs(TS_STORAGE[probe]) do
      ts_pcs[#ts_pcs + 1] = {
        abstract_syntax   = fallback_storage_uid,
        transfer_syntaxes = { ts_uid },
      }
    end
    local fok, _, fresults, finfo = dicom.associate_extended(
        host, port, calling_ae, called_ae, ts_pcs,
        merge_opts(active_opts, { no_cache = true }))
    if fok and fresults then
      info.associations = info.associations + finfo.associations
      info.associations_planned = info.associations_planned
          + finfo.associations_planned
      for k, fr in ipairs(fresults) do
        local ts_uid = TS_STORAGE[probe][k]
        local ts_label = dicom.TRANSFER_SYNTAX_NAMES[ts_uid] or ts_uid
        if fr.result == 0 then
          accepted_ts_uids[ts_uid] = true
          accepted_ts_names[ts_label] = true
        elseif fr.result ~= nil then
          rejected_ts[#rejected_ts + 1] = ts_label
        end
      end
    end
  end

  -- Build stable XML table (out) and compact text output (lines) in parallel.
  local lines = {}
  local function add_kv(key, val, show_text)
    out[key] = val
    if show_text ~= false then
      lines[#lines + 1] = string.format("  %s: %s", key, tostring(val))
    end
  end

  add_kv("Implementation", impl_str)
  if info.impl_uid then
    add_kv("Class UID", info.impl_uid, verbose or not vendor)
  end
  if info.impl_version
      and (not vendor or clean_version ~= info.impl_version) then
    add_kv("Version", info.impl_version, verbose or not vendor)
  end

  if info.max_pdu == 0 then
    add_kv("Max PDU", "0 (unlimited)")
  elseif info.max_pdu then
    add_kv("Max PDU", info.max_pdu)
  end

  if verbose or info.errors or downgraded_from then
    local n = info.associations
    if info.errors then
      local answered = 0
      for _, r in ipairs(pc_results) do
        if r.result ~= nil then answered = answered + 1 end
      end
      add_kv("Probe", string.format(
          "%s (%d of %d contexts answered, %d of %d associations)",
          probe, answered, #pcs, n, info.associations_planned))
      add_kv("Warning", "results are partial: "
          .. table.concat(info.errors, "; "))
    else
      local dnote = downgraded_from and string.format(
          ", auto-downgraded from %s for fragile SCP", downgraded_from) or ""
      local what = (ts_probe_count > 0)
          and string.format("%d SOP class%s + %d transfer syntaxes",
              sop_count, sop_count == 1 and "" or "es", ts_probe_count)
          or string.format("%d SOP class%s",
              sop_count, sop_count == 1 and "" or "es")
      add_kv("Probe", string.format("%s (%s, %d association%s%s)",
          probe, what, n, n == 1 and "" or "s", dnote))
    end
  end

  local services = summarize_services(pc_results, entries)
  local svc_out, svc_lines = stdnse.output_table(), {}
  local aet_arg = aet_reject and (
      (aet_reject.reason == 7) and "dicom.called_aet"
      or (aet_reject.reason == 3) and "dicom.calling_aet"
      or "dicom.called_aet / dicom.calling_aet")
  for _, spec in ipairs(SERVICE_ORDER) do
    local s = services[spec.key]
    local val
    local is_gated = aet_reject and aet_reject.gated[spec.key] and not s
    if is_gated and (verbose or spec.key == "qr" or spec.key == "storage") then
      val = string.format("gated (%s - pass a recognized %s)",
          aet_reject.reason_text or "AET rejected", aet_arg)
    elseif verbose or (s and s.accepted) then
      val = service_line(spec.key, s)
    end
    if val then
      svc_out[spec.label] = val
      svc_lines[#svc_lines + 1] = spec.label .. ": " .. val
    end
  end
  if #svc_lines > 0 then
    out["Services"] = svc_out
    append_list(lines, "Services", svc_lines)
  end

  -- Accepted SOP Classes: always a <table> in XML; compact count in default.
  out["Accepted SOP Classes"] = accepted
  if verbose and #accepted > 0 then
    append_list(lines, "Accepted SOP Classes", accepted)
  elseif #accepted == 0 then
    lines[#lines + 1] = string.format(
        "  Accepted SOP Classes: 0 of %d", sop_count)
  elseif probe == "basic" then
    lines[#lines + 1] = string.format(
        "  Accepted SOP Classes: %d of %d (%s)",
        #accepted, sop_count, accepted[1])
  else
    lines[#lines + 1] = string.format(
        "  Accepted SOP Classes: %d of %d (use -v to list all)",
        #accepted, sop_count)
  end

  -- Transfer Syntaxes: always a <table> in XML; compact summary in default.
  local ts_sorted = sorted_keys(accepted_ts_names)
  if #ts_sorted > 0 then
    out["Transfer Syntaxes"] = ts_sorted
    if verbose then
      append_list(lines, "Transfer Syntaxes", ts_sorted)
    else
      lines[#lines + 1] = "  Transfer Syntaxes: "
          .. summarize_transfer_syntaxes(accepted_ts_uids)
    end
  end

  local sec = security_lines(services, called_ae, info, aet_reject)
  out["Security"] = sec
  append_list(lines, "Security", sec)

  -- Rejected SOP classes and codecs logged at debug level (-d).
  for _, code in ipairs(DEBUG_RESULT_ORDER) do
    local names = rejected[code]
    if names then
      stdnse.debug1("%s (%d): %s", dicom.PC_RESULT_NAMES[code], #names,
          table.concat(names, ", "))
    end
  end
  if rejected.unknown then
    stdnse.debug1("unknown-result (%d): %s", #rejected.unknown,
        table.concat(rejected.unknown, ", "))
  end
  if #rejected_ts > 0 then
    stdnse.debug1("transfer-syntaxes-not-supported (%d): %s",
        #rejected_ts, table.concat(rejected_ts, ", "))
  end

  return out, "\n" .. table.concat(lines, "\n")
end
