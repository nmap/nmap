description = [[
Retrieves DICOM instances (images, reports, structured reports) from a
Service Class Provider (SCP) via DIMSE C-GET and saves them as Part 10
<code>.dcm</code> files.

Discovers studies via C-FIND (or uses <code>dicom-get.study_uid</code>),
automatically falling back from Study Root to Patient Root when
<code>info_model</code> is unset, then negotiates C-GET plus storage SOP
classes with SCP role selection (PS3.7 D.3.3.4) and compressed transfer
syntaxes, saves incoming C-STORE datasets, and sends C-CANCEL-RQ once
<code>max_instances</code> is reached.

WARNING: Intrusive script that downloads actual patient data (PHI/PII). Only
run against systems with explicit authorization.
]]

---
-- @usage
-- nmap -p 4242 --script dicom-get \
--   --script-args 'dicom-get.called_ae=ORTHANC,dicom-get.save=/tmp/dcm' \
--   <target>
-- @usage
-- nmap -p 4242 --script dicom-get \
--   --script-args 'dicom-get.study_uid=1.2.3.4.5,dicom-get.save=/tmp/dcm' \
--   <target>
--
-- @args dicom-get.called_ae        Target AE Title (default: dicom.called_aet
--                                  or "ANY-SCP").
-- @args dicom-get.calling_ae       Our AE Title (default: dicom.calling_aet
--                                  or "NMAP-GET").
-- @args dicom-get.save             Directory to save .dcm files (required).
-- @args dicom-get.study_uid        Specific StudyInstanceUID (default: C-FIND).
-- @args dicom-get.series_uid       SeriesInstanceUID (requires study_uid).
-- @args dicom-get.sop_instance_uid Specific SOPInstanceUID for IMAGE level.
-- @args dicom-get.patient_name     PatientName C-FIND filter (default: "*").
-- @args dicom-get.patient_id       PatientID C-FIND filter (default: "").
-- @args dicom-get.modality         Modality C-FIND filter (default: "").
-- @args dicom-get.level            "STUDY" (default), "SERIES", or "IMAGE".
-- @args dicom-get.max_studies      Max studies to retrieve (default: 5).
-- @args dicom-get.max_instances    Max instances per study; 0 = unlimited (50).
-- @args dicom-get.timeout          DIMSE timeout timespec or seconds (30s).
-- @args dicom-get.max_pdu          Max PDU length in bytes (default: 16384).
-- @args dicom-get.info_model       "study" (default) or "patient".
-- @args dicom-get.part10           Prepend Part 10 header (default: true).
--
-- @output
-- PORT     STATE SERVICE
-- 4242/tcp open  dicom
-- | dicom-get:
-- |   Target AE: ORTHANC
-- |   Calling AE: NMAP-GET
-- |   Studies discovered: 1 (via C-FIND, Study Root)
-- |   Retrieved:
-- |     Study 1.2.826.0.1.3680043.8.498.1 - Doe^John (PAT001)
-- |       Saved: 5 instances (612.4 KB)
-- |   Total: 5 instances, 612.4 KB saved to /tmp/dcm
-- |_  WARNING: Patient data downloaded without authentication
--
-- @xmloutput
-- <elem key="Target AE">ORTHANC</elem>
-- <elem key="Calling AE">NMAP-GET</elem>
-- <elem key="Studies discovered">1 (via C-FIND, Study Root)</elem>
-- <table key="Retrieved">
--   <elem>Study 1.2.826.0.1.3680043.8.498.1 - Doe^John (PAT001)</elem>
--   <elem>  Saved: 5 instances (612.4 KB)</elem>
-- </table>
-- <elem key="Total">5 instances, 612.4 KB saved to /tmp/dcm</elem>
-- <elem key="WARNING">Patient data downloaded without authentication</elem>
--
-- @see dicom-cfind-ls.nse
-- @see dicom-info.nse
-- @see dicom-ping.nse
-- @see dicom-brute.nse
---

author = {
  "Paulino Calderon <paulino()calderonpale.com>",
  "Tyler M <tmart234()gmail.com>",
}
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "intrusive"}

local dicom     = require "dicom"
local io        = require "io"
local lfs       = require "lfs"
local math      = require "math"
local nmap      = require "nmap"
local os        = require "os"
local shortport = require "shortport"
local stdnse    = require "stdnse"
local string    = require "string"

portrule = shortport.port_or_service(
  {104, 2345, 2761, 2762, 4242, 11112}, {"dicom", "dicom-tls"}, "tcp", "open")

local TS = dicom.TRANSFER_SYNTAX
local PATH_SEP = lfs.get_path_separator()
local VALID_LEVELS = { STUDY = true, SERIES = true, IMAGE = true }
local DEFAULT_RETRIES, MAX_CANCEL_DRAIN = 2, 64
local MAX_POST_CANCEL_STORE, MAX_UNEXPECTED_CMDS, COMPACT_SOP_COUNT = 16, 16, 12

local UNCOMPRESSED_TS = { TS.EXPLICIT_LE, TS.IMPLICIT_LE, TS.EXPLICIT_BE }
local COMPRESSED_TS = {
  TS.JPEG_LOSSLESS, TS.JPEG_LOSSLESS_NH, TS.JPEG_BASELINE, TS.JPEG_EXTENDED,
  TS.JPEG_LS, TS.JPEG_LS_LOSSY, TS.JPEG2000_LOSSLESS, TS.JPEG2000,
  TS.HTJ2K_LOSSLESS, TS.RLE,
}
local STORE_TS = { TS.EXPLICIT_LE, TS.IMPLICIT_LE }
for _, uid in ipairs(COMPRESSED_TS) do STORE_TS[#STORE_TS + 1] = uid end

-- Storage SOP suffixes under 1.2.840.10008.5.1.4.1.1.; first 12 are the
-- compact fallback set for fragile SCPs that abort multi-KB A-ASSOCIATE-RQ.
local STORAGE_SOPS = {}
for i, suf in ipairs({
  "2", "4", "7", "6.1", "1", "1.1", "1.2", "12.1", "20", "128", "104.1",
  "88.11", "2.1", "4.1", "7.1", "7.2", "7.3", "7.4", "3.1", "1.1.1", "1.2.1",
  "13.1.3", "12.1.1", "12.2", "12.2.1", "130", "128.1", "77.1.1", "77.1.4",
  "88.22", "88.33", "88.59", "11.1", "481.1", "481.2", "481.3", "481.5",
  "481.8",
}) do
  STORAGE_SOPS[i] = "1.2.840.10008.5.1.4.1.1." .. suf
end

local function str_arg(key, default)
  local v = stdnse.get_script_args("dicom-get." .. key)
  if v == nil or type(v) == "boolean" then return default end
  return tostring(v)
end

local function int_arg(key, default, min_val)
  local n = tonumber(stdnse.get_script_args("dicom-get." .. key))
  if not n then return default end
  n = math.floor(n)
  return (min_val and n < min_val) and min_val or n
end

local function fmt_bytes(n)
  if n < 1024 then return string.format("%d B", n) end
  if n < 1024 * 1024 then return string.format("%.1f KB", n / 1024) end
  return string.format("%.1f MB", n / (1024 * 1024))
end

local function eff_pdu(srv, cli)
  -- Per PS3.8 Annex D.1.1, server_max_pdu == 0 means unlimited.
  return (srv and srv > 0) and math.min(srv, cli) or cli
end

local function clean_cmd_str(elem)
  local v = elem and ((elem.raw ~= nil) and elem.raw or elem.value)
  return v and tostring(v):gsub("%z", ""):gsub("%s+$", "") or ""
end

local function is_dicom_err(s)
  s = tostring(s or "")
  return s:find("^REJECT%(") ~= nil or s == "A-ABORT"
end

local function close_assoc(sock, clean)
  if clean then dicom.do_release(sock, 3) else dicom.do_abort(sock) end
end

local function tag(g, e, vr, val)
  return { group = g, elem = e, vr = vr, value = val or "" }
end

local function is_dir(path) return (pcall(lfs.dir, path)) end

local function mkdir_p(dir)
  local clean = tostring(dir):gsub("[/\\]+$", "")
  if clean == "" then return nil, "empty save directory" end
  if is_dir(clean) then return true end
  local ok, err = lfs.mkdir(clean)
  if ok or is_dir(clean) then return true end
  local parent = clean:match("^(.*)[/\\][^/\\]+$")
  if parent and parent ~= "" and parent ~= clean
      and not parent:match("^[A-Za-z]:$") then
    local pok, perr = mkdir_p(parent)
    if not pok then return nil, perr end
    ok, err = lfs.mkdir(clean)
    if ok or is_dir(clean) then return true end
  end
  return nil, string.format(
      "cannot create directory %q: %s", clean, tostring(err))
end

local function prepare_save_dir(dir)
  local ok, err = mkdir_p(dir)
  if not ok then return nil, err end
  local clean = tostring(dir):gsub("[/\\]+$", "")
  local probe = string.format("%s%s.nmap_dcm_%d_%d", clean, PATH_SEP,
      os.time(), math.random(100000, 999999))
  local f, ferr = io.open(probe, "wb")
  if not f then
    return nil, string.format(
        "save directory %q is not writable: %s", clean, tostring(ferr))
  end
  f:close()
  os.remove(probe)
  return clean
end

local function safe_dcm_filename(sop_instance, used_names)
  local base = tostring(sop_instance or "")
      :gsub("[^%w%.%-_]", "_"):gsub("%.%.+", "_")
      :gsub("^[%._%-]+", ""):gsub("[%._%-]+$", "")
  if #base > 120 then base = base:sub(1, 120) end
  if base == "" then base = dicom.generate_fake_uid() end
  local name, n = base .. ".dcm", 1
  while used_names[name] do
    n = n + 1
    name = string.format("%s_%d.dcm", base, n)
  end
  used_names[name] = true
  return name
end

local function build_part10_header(sop_class, sop_instance, ts_uid)
  local meta = dicom.explicit_elem(0x0002, 0x0001, "OB", "\x00\x01")
      .. dicom.explicit_elem(0x0002, 0x0002, "UI", sop_class or "")
      .. dicom.explicit_elem(0x0002, 0x0003, "UI", sop_instance or "")
      .. dicom.explicit_elem(0x0002, 0x0010, "UI", ts_uid or TS.IMPLICIT_LE)
      .. dicom.explicit_elem(0x0002, 0x0012, "UI", dicom.IMPL_CLASS_UID)
      .. dicom.explicit_elem(0x0002, 0x0013, "SH", dicom.IMPL_VERSION)
  return string.rep("\x00", 128) .. "DICM"
      .. dicom.explicit_elem(0x0002, 0x0000, "UL", #meta) .. meta
end

local function assoc_tls_retry(host, port, called_ae, calling_ae, pcs, max_pdu,
    timeout_s, roles, tls)
  local ok, sock, pctxs, srv_pdu, _, ac = dicom.do_associate(host, port,
      called_ae, calling_ae, pcs, max_pdu, timeout_s, nil, roles, tls,
      DEFAULT_RETRIES)
  local s = tostring(sock)
  if not ok and not tls and stdnse.get_script_args("dicom.tls") == nil
      and (s == "UNEXPECTED_PDU(0x15)" or s == "UNEXPECTED_PDU(0x16)") then
    stdnse.debug1("dicom-get: TLS record on plaintext; retrying TLS")
    tls = true
    ok, sock, pctxs, srv_pdu, _, ac = dicom.do_associate(host, port,
        called_ae, calling_ae, pcs, max_pdu, timeout_s, nil, roles, true,
        DEFAULT_RETRIES)
  end
  return ok, sock, pctxs, srv_pdu, ac, tls
end

local function split_uids(raw)
  local out = {}
  for uid in tostring(raw or ""):gmatch("[^\\]+") do
    local c = uid:match("^%s*(.-)%s*$")
    if c:match("^[0-9][0-9%.]+$") then out[#out + 1] = c end
  end
  return out
end

-- Run a single C-FIND query on an open association, cancelling at limit.
local function run_cfind_query(sock, ts, eff_max, timeout_s, find_sop, level,
    query_tags, limit, msg_id, carry)
  local sok, serr = dicom.send_dimse(sock, 1,
      dicom.build_cfind_rq(msg_id, find_sop),
      dicom.build_cfind_dataset(level, query_tags, ts), eff_max)
  if not sok then
    return nil, "SEND_FAILED: " .. tostring(serr), carry, false
  end

  local rows, cancelled, drain = {}, false, 0
  carry = carry or ""
  while true do
    local pt, cmd, ds, raw
    pt, cmd, ds, raw, carry = dicom.recv_dimse(sock, timeout_s, carry)
    if not pt then return nil, tostring(raw), carry, false end
    if pt == dicom.PDU_CODES.ABORT then return nil, "A-ABORT", carry, false end
    if pt ~= dicom.PDU_CODES.DATA then
      return nil, string.format("UNEXPECTED_PDU(0x%02X)", pt), carry, false
    end

    local status = (cmd and cmd["0000,0900"])
        and cmd["0000,0900"].value or 0xFFFF
    if status == dicom.STATUS.PENDING
        or status == dicom.STATUS.PENDING_WARN then
      if cancelled then
        drain = drain + 1
        if drain >= MAX_CANCEL_DRAIN then return rows, nil, carry, false end
      else
        local elems = (ds and #ds > 0) and dicom.parse_dataset(ds, ts) or nil
        if elems then rows[#rows + 1] = elems end
        if limit > 0 and #rows >= limit then
          cancelled = true
          if not dicom.send_dimse(sock, 1,
              dicom.build_ccancel_rq(msg_id), nil, eff_max) then
            return rows, nil, carry, false
          end
        end
      end
    elseif status == dicom.STATUS.SUCCESS or status == dicom.STATUS.CANCEL then
      return rows, nil, carry, true
    else
      local comment = clean_cmd_str(cmd and cmd["0000,0902"])
      local err = string.format("DIMSE_STATUS(0x%04X)", status)
      return nil,
          (comment ~= "" and (err .. ": " .. comment) or err), carry, true
    end
  end
end

-- Discover studies via Study Root or Patient Root (PATIENT -> STUDY) C-FIND.
local function discover_studies(host, port, called_ae, calling_ae, info_model,
    explicit_model, pat_name, pat_id, modality, max_pdu, timeout_s,
    max_studies, tls)
  local find_sop = (info_model == "patient")
      and dicom.SOP_CLASS.PATIENT_ROOT_QR_FIND
      or dicom.SOP_CLASS.STUDY_ROOT_QR_FIND

  local ok, sock, pctxs, srv_pdu, _, used_tls = assoc_tls_retry(host, port,
      called_ae, calling_ae,
      {{ abstract_syntax = find_sop, transfer_syntaxes = UNCOMPRESSED_TS }},
      max_pdu, timeout_s, nil, tls)
  if not ok then
    local err_s = tostring(sock)
    return nil, err_s, info_model, used_tls, is_dicom_err(err_s)
  end

  if not (pctxs[1] and pctxs[1].accepted) then
    dicom.do_release(sock, 3)
    if not explicit_model and info_model == "study" then
      stdnse.debug1("C-FIND: Study Root rejected; retrying Patient Root")
      return discover_studies(host, port, called_ae, calling_ae, "patient",
          true, pat_name, pat_id, modality, max_pdu, timeout_s,
          max_studies, used_tls)
    end
    return nil, "No accepted presentation context for C-FIND",
        info_model, used_tls, true
  end

  local ts = dicom.get_accepted_ts(pctxs, 1) or TS.EXPLICIT_LE
  local eff_max = eff_pdu(srv_pdu, max_pdu)
  local studies, seen_uids, carry, msg_id = {}, {}, "", 0
  local clean_assoc

  local function add_study(elems, fb_name, fb_id)
    local uid = elems["0020,000D"] or ""
    if uid == "" or seen_uids[uid] then return end
    seen_uids[uid] = true
    local pname = elems["0010,0010"]
    local pid   = elems["0010,0020"]
    studies[#studies + 1] = {
      study_uid    = uid,
      patient_name = (pname and pname ~= "" and pname) or fb_name or "",
      patient_id   = (pid and pid ~= "" and pid) or fb_id or "",
      sop_classes  = split_uids(elems["0008,0062"]),
    }
  end

  local function study_tags(for_pid, include_name)
    local t = {
      tag(0x0010, 0x0020, "LO", for_pid), tag(0x0020, 0x000D, "UI"),
      tag(0x0008, 0x0061, "CS", modality), tag(0x0008, 0x0062, "UI"),
      tag(0x0008, 0x1030, "LO"),
    }
    if include_name then t[#t + 1] = tag(0x0010, 0x0010, "PN", pat_name) end
    return t
  end

  if info_model == "patient" then
    msg_id = msg_id + 1
    local pats, perr
    pats, perr, carry, clean_assoc = run_cfind_query(sock, ts, eff_max,
        timeout_s, find_sop, "PATIENT", {
          tag(0x0010, 0x0010, "PN", pat_name),
          tag(0x0010, 0x0020, "LO", pat_id),
        }, max_studies, msg_id, carry)
    if not pats then
      close_assoc(sock, clean_assoc)
      return nil, perr, info_model, used_tls, true
    end
    local last_serr
    for _, p in ipairs(pats) do
      if #studies >= max_studies then break end
      local pid, pname = p["0010,0020"] or "", p["0010,0010"] or ""
      if pid ~= "" then
        msg_id = msg_id + 1
        local rows, serr
        rows, serr, carry, clean_assoc = run_cfind_query(sock, ts, eff_max,
            timeout_s, find_sop, "STUDY", study_tags(pid, false),
            max_studies - #studies, msg_id, carry)
        if not rows then
          last_serr = serr
          if not clean_assoc then break end
        else
          for _, r in ipairs(rows) do add_study(r, pname, pid) end
        end
      end
    end
    if #studies == 0 and last_serr then
      close_assoc(sock, clean_assoc)
      return nil, last_serr, info_model, used_tls, true
    end
  else
    msg_id = msg_id + 1
    local rows, serr, _
    rows, serr, _, clean_assoc = run_cfind_query(sock, ts, eff_max,
        timeout_s, find_sop, "STUDY", study_tags(pat_id, true),
        max_studies, msg_id, carry)
    if not rows then
      close_assoc(sock, clean_assoc)
      if not explicit_model
          and tostring(serr):find("DIMSE_STATUS%(0x0122%)") then
        stdnse.debug1("C-FIND: Study Root unsupported; retrying Patient Root")
        return discover_studies(host, port, called_ae, calling_ae, "patient",
            true, pat_name, pat_id, modality, max_pdu, timeout_s,
            max_studies, used_tls)
      end
      return nil, serr, info_model, used_tls, true
    end
    for _, r in ipairs(rows) do add_study(r) end
  end

  close_assoc(sock, clean_assoc)
  return studies, nil, info_model, used_tls, true
end

-- Build presentation contexts + SCP role selection for C-GET sub-operations.
local function build_cget_pcs(get_sop, study_sops, compact)
  local pcs = {{
    abstract_syntax = get_sop, transfer_syntaxes = UNCOMPRESSED_TS,
  }}
  local pc_to_sop, roles, seen = { [1] = get_sop }, {}, { [get_sop] = true }

  local function add_pc(sop, ts_list)
    if #pcs >= 128 then return false end
    pcs[#pcs + 1] = { abstract_syntax = sop, transfer_syntaxes = ts_list }
    pc_to_sop[2 * #pcs - 1] = sop
    return true
  end

  if study_sops and #study_sops > 0 then
    local unique = {}
    for _, sop in ipairs(study_sops) do
      if sop and not seen[sop] then
        seen[sop] = true
        unique[#unique + 1] = sop
      end
    end
    local per_codec = not compact and (#unique * (1 + #COMPRESSED_TS) <= 127)
    local limit = compact and math.min(#unique, COMPACT_SOP_COUNT) or #unique
    local ts_list = compact and UNCOMPRESSED_TS or STORE_TS
    for i = 1, limit do
      local sop = unique[i]
      if per_codec then
        add_pc(sop, UNCOMPRESSED_TS)
        for _, ts_uid in ipairs(COMPRESSED_TS) do add_pc(sop, { ts_uid }) end
      elseif not add_pc(sop, ts_list) then
        break
      end
      roles[#roles + 1] = { uid = sop, scu = false, scp = true }
    end
    return pcs, roles, pc_to_sop
  end

  local n = compact and COMPACT_SOP_COUNT or #STORAGE_SOPS
  local ts_list = compact and UNCOMPRESSED_TS or STORE_TS
  for i = 1, n do
    local sop = STORAGE_SOPS[i]
    if not seen[sop] then
      seen[sop] = true
      if not add_pc(sop, ts_list) then break end
      roles[#roles + 1] = { uid = sop, scu = false, scp = true }
    end
  end
  return pcs, roles, pc_to_sop
end

local function describe_cget_status(code, failed, comment)
  local label = (code == 0x0124 and "Not Authorized (0x0124)")
      or (code == 0x0122 and "SOP Class Not Supported (0x0122)")
      or (code >= 0xA700 and code <= 0xA7FF
          and string.format("Out of Resources (0x%04X)", code))
      or (code >= 0xA900 and code <= 0xA9FF
          and string.format(
              "Identifier does not match SOP Class (0x%04X)", code))
      or (code >= 0xC000 and code <= 0xCFFF
          and string.format("Unable to process (0x%04X)", code))
      or string.format("C-GET status 0x%04X", code)
  if failed and failed > 0 then
    label = label .. string.format(" (%d failed)", failed)
  end
  return (comment and comment ~= "") and (label .. ": " .. comment) or label
end

local function do_cget(host, port, called_ae, calling_ae, get_sop, query_tags,
    level, max_pdu, timeout_s, save_dir, max_instances, add_part10, tls,
    used_names, study_sops)
  local pcs, roles, pc_to_sop = build_cget_pcs(get_sop, study_sops, false)
  local ok, sock, pctxs, srv_pdu, _, used_tls = assoc_tls_retry(host, port,
      called_ae, calling_ae, pcs, max_pdu, timeout_s, roles, tls)

  if not ok and (tostring(sock) == "A-ABORT"
      or tostring(sock) == "CONNECTION_RESET") then
    stdnse.debug1("C-GET: large RQ failed (%s); retrying compact SOP list",
        tostring(sock))
    pcs, roles, pc_to_sop = build_cget_pcs(get_sop, study_sops, true)
    ok, sock, pctxs, srv_pdu, _, used_tls = assoc_tls_retry(host, port,
        called_ae, calling_ae, pcs, max_pdu, timeout_s, roles, used_tls)
  end

  if not ok then
    local err_s = tostring(sock)
    return 0, 0, 0, err_s, nil, used_tls, is_dicom_err(err_s), false
  end
  if not (pctxs[1] and pctxs[1].accepted) then
    dicom.do_release(sock, 3)
    return 0, 0, 0, "C-GET SOP class rejected by SCP", nil, used_tls,
        true, true
  end

  local has_storage = false
  for pid, pc in pairs(pctxs) do
    if pid ~= 1 and pc.accepted then has_storage = true; break end
  end
  if not has_storage then
    dicom.do_release(sock, 3)
    return 0, 0, 0,
        "No storage presentation contexts accepted for C-GET sub-operations",
        nil, used_tls, true, false
  end

  local ts = dicom.get_accepted_ts(pctxs, 1) or TS.EXPLICIT_LE
  local eff_max = eff_pdu(srv_pdu, max_pdu)
  local sok, serr = dicom.send_dimse(sock, 1, dicom.build_cget_rq(1, get_sop),
      dicom.build_cget_dataset(level, query_tags, ts), eff_max)
  if not sok then
    dicom.do_abort(sock)
    return 0, 0, 0, "Failed to send C-GET-RQ: " .. tostring(serr),
        nil, used_tls, true, false
  end

  local saved, write_errors, total_bytes = 0, 0, 0
  local carry, cancel_sent, post_cancel, pending_drain = "", false, 0, 0
  local unexpected = 0
  local cget_err, cget_warn, cget_rejected, clean_assoc = nil, nil, false, true

  while true do
    local pt, cmd, resp_ds, raw, in_pctx
    pt, cmd, resp_ds, raw, carry, in_pctx =
        dicom.recv_dimse(sock, timeout_s, carry)
    if not pt then
      cget_err, clean_assoc = "C-GET receive error: " .. tostring(raw), false
      break
    elseif pt == dicom.PDU_CODES.ABORT then
      cget_err, clean_assoc = "C-GET aborted by SCP (A-ABORT)", false
      break
    elseif pt ~= dicom.PDU_CODES.DATA then
      cget_err = string.format("Unexpected PDU 0x%02X during C-GET", pt)
      clean_assoc = false
      break
    end

    local cmd_field = (cmd and cmd["0000,0100"]) and cmd["0000,0100"].value or 0
    if cmd_field == dicom.COMMAND_FIELD.C_STORE_RQ then
      local store_pctx = in_pctx or 1
      local sop_class = clean_cmd_str(cmd["0000,0002"])
      local eff_class = (sop_class ~= "") and sop_class
          or pc_to_sop[store_pctx] or ""
      local sop_instance = clean_cmd_str(cmd["0000,1000"])
      local msg_id_rsp = (cmd["0000,0110"]) and cmd["0000,0110"].value or 1
      local store_ts = dicom.get_accepted_ts(pctxs, store_pctx) or ts
      local rsp_status = dicom.STATUS.SUCCESS

      if max_instances > 0 and saved >= max_instances then
        post_cancel = post_cancel + 1
      elseif not resp_ds or #resp_ds == 0 then
        write_errors, rsp_status = write_errors + 1, dicom.STATUS.FAIL_ERROR
      else
        local filename = safe_dcm_filename(sop_instance, used_names)
        local eff_uid = (sop_instance ~= "") and sop_instance
            or filename:gsub("%.dcm$", "")
        local data = add_part10
            and (build_part10_header(eff_class, eff_uid, store_ts) .. resp_ds)
            or resp_ds
        local wok, werr = dicom.write_file(save_dir .. PATH_SEP .. filename,
            data)
        if wok then
          saved, total_bytes = saved + 1, total_bytes + #data
          stdnse.debug1("C-GET: saved %s (%s)", filename, fmt_bytes(#data))
        else
          write_errors = write_errors + 1
          rsp_status = dicom.STATUS.FAIL_REFUSED_MV
          stdnse.debug1("C-GET: save failed for %s: %s",
              filename, tostring(werr))
        end
      end

      local rok, rerr = dicom.send_dimse(sock, store_pctx,
          dicom.build_cstore_rsp(
              msg_id_rsp, eff_class, sop_instance, rsp_status),
          nil, eff_max)
      if not rok then
        cget_err = "Failed to send C-STORE-RSP: " .. tostring(rerr)
        clean_assoc = false
        break
      end

      if max_instances > 0 and saved >= max_instances and not cancel_sent then
        cancel_sent = true
        stdnse.debug1("C-GET: max_instances (%d) reached; sending C-CANCEL-RQ",
            max_instances)
        if not dicom.send_dimse(sock, 1, dicom.build_ccancel_rq(1),
            nil, eff_max) then
          clean_assoc = false
          break
        end
      end
      if cancel_sent and post_cancel >= MAX_POST_CANCEL_STORE then
        clean_assoc = false
        break
      end

    elseif cmd_field == dicom.COMMAND_FIELD.C_GET_RSP then
      local status = (cmd["0000,0900"]) and cmd["0000,0900"].value or 0xFFFF
      local failed = (cmd["0000,1022"]) and cmd["0000,1022"].value or 0
      if status == dicom.STATUS.PENDING
          or status == dicom.STATUS.PENDING_WARN then
        if cancel_sent then
          pending_drain = pending_drain + 1
          if pending_drain >= MAX_CANCEL_DRAIN then
            clean_assoc = false
            break
          end
        end
      else
        local comment = clean_cmd_str(cmd["0000,0902"])
        if status == dicom.STATUS.SUCCESS
            or (cancel_sent and status == dicom.STATUS.CANCEL) then
          if failed > 0 then
            cget_warn = string.format(
                "SCP reported %d failed sub-operation%s",
                failed, failed == 1 and "" or "s")
          end
        elseif status == dicom.STATUS.WARN_COERCE and saved > 0 then
          cget_warn = string.format(
              "partial retrieval: SCP reported %d failed sub-operation%s"
              .. " (status 0xB000)",
              failed, failed == 1 and "" or "s")
        else
          if status == 0x0122 then cget_rejected = true end
          cget_err = describe_cget_status(status, failed, comment)
        end
        break
      end
    else
      unexpected = unexpected + 1
      if unexpected >= MAX_UNEXPECTED_CMDS then
        cget_err, clean_assoc = "Too many unexpected DIMSE commands", false
        break
      end
    end
  end

  close_assoc(sock, clean_assoc)
  return saved, total_bytes, write_errors, cget_err, cget_warn, used_tls,
      true, cget_rejected
end

local function mark_dicom_port(host, port, tls)
  local cur = port.version and port.version.name
  if not cur or cur == "" or cur == "unknown"
      or cur == "dicom" or cur == "dicom-tls" then
    port.version.name = tls and "dicom-tls" or "dicom"
    nmap.set_port_version(host, port)
  end
end

local function inst_label(n)
  return string.format("%d instance%s", n, n == 1 and "" or "s")
end

action = function(host, port)
  local out = stdnse.output_table()
  local called_ae = str_arg("called_ae",
      stdnse.get_script_args("dicom.called_aet") or "ANY-SCP")
  local calling_ae = str_arg("calling_ae",
      stdnse.get_script_args("dicom.calling_aet") or "NMAP-GET")
  if #called_ae > 16 or #calling_ae > 16 then
    out["Error"] = "Called/Calling AE Title must be at most 16 bytes."
    return out
  end

  local save_arg = str_arg("save", nil)
  if not save_arg or save_arg == "" then
    out["Error"] = "dicom-get.save is required. "
        .. "Specify a directory to save retrieved .dcm files."
    return out
  end

  local study_uid  = str_arg("study_uid", nil)
  local series_uid = str_arg("series_uid", nil)
  local sop_instance_uid = str_arg("sop_instance_uid", nil)
  local pat_name = str_arg("patient_name", "*")
  local pat_id   = str_arg("patient_id", "")
  local modality = str_arg("modality", "")

  local level = str_arg("level", "STUDY"):upper()
  if not VALID_LEVELS[level] then level = "STUDY" end
  if sop_instance_uid and sop_instance_uid ~= "" then
    level = "IMAGE"
  elseif series_uid and series_uid ~= "" and level == "STUDY" then
    level = "SERIES"
  end

  if (series_uid and series_uid ~= "" and (not study_uid or study_uid == ""))
      or (level == "SERIES" and (not series_uid or series_uid == ""))
      or (level == "IMAGE" and (not sop_instance_uid or sop_instance_uid == ""
          or not series_uid or series_uid == ""
          or not study_uid or study_uid == "")) then
    out["Error"] = "dicom-get: SERIES requires study_uid+series_uid; "
        .. "IMAGE requires study_uid+series_uid+sop_instance_uid."
    return out
  end

  local max_studies   = int_arg("max_studies", 5, 1)
  local max_instances = int_arg("max_instances", 50, 0)
  local max_pdu       = int_arg("max_pdu", 16384, 512)
  local raw_to        = stdnse.get_script_args("dicom-get.timeout")
  local parsed_to     = raw_to and stdnse.parse_timespec(tostring(raw_to))
  local timeout_s     = (parsed_to and parsed_to > 0) and parsed_to or 30
  local add_part10    = dicom.parse_bool_arg(
      stdnse.get_script_args("dicom-get.part10"), true)

  local model_arg = str_arg("info_model", nil)
  local model_lc = model_arg and model_arg:lower()
  local explicit_model = (model_lc == "study" or model_lc == "patient")
  local info_model = explicit_model and model_lc or "study"

  local save_dir, dir_err = prepare_save_dir(save_arg)
  if not save_dir then out["Error"] = dir_err; return out end

  out["Target AE"], out["Calling AE"] = called_ae, calling_ae
  local tls, studies, disc_err = dicom.tls_enabled(port), nil, nil
  local results, used_names, any_dicom = {}, {}, false
  local grand_saved, grand_bytes, grand_errors = 0, 0, 0

  dicom.with_host_lock(host, function()
    if study_uid and study_uid ~= "" then
      studies = {{
        study_uid = study_uid, patient_name = "(specified)",
        patient_id = pat_id, sop_classes = {},
      }}
    else
      local d_conf
      studies, disc_err, info_model, tls, d_conf = discover_studies(host, port,
          called_ae, calling_ae, info_model, explicit_model, pat_name, pat_id,
          modality, max_pdu, timeout_s, max_studies, tls)
      if d_conf then any_dicom = true end
      if not studies or #studies == 0 then return end
    end

    for _, study in ipairs(studies) do
      if study.study_uid ~= "" then
        local function build_tags(model)
          local t = { tag(0x0020, 0x000D, "UI", study.study_uid) }
          if model == "patient" and study.patient_id ~= "" then
            t[#t + 1] = tag(0x0010, 0x0020, "LO", study.patient_id)
          end
          if series_uid and series_uid ~= "" then
            t[#t + 1] = tag(0x0020, 0x000E, "UI", series_uid)
          end
          if sop_instance_uid and sop_instance_uid ~= "" then
            t[#t + 1] = tag(0x0008, 0x0018, "UI", sop_instance_uid)
          end
          return t
        end

        local get_sop = (info_model == "patient")
            and dicom.SOP_CLASS.PATIENT_ROOT_QR_GET
            or dicom.SOP_CLASS.STUDY_ROOT_QR_GET
        local saved, bytes, errs, cget_err, cget_warn, used_tls, conf, rej =
            do_cget(host, port, called_ae, calling_ae, get_sop,
                build_tags(info_model), level, max_pdu, timeout_s, save_dir,
                max_instances, add_part10, tls, used_names, study.sop_classes)
        tls = used_tls
        if conf then any_dicom = true end

        if rej and not explicit_model and info_model == "study" then
          stdnse.debug1("C-GET: Study Root rejected; retrying Patient Root")
          info_model = "patient"
          saved, bytes, errs, cget_err, cget_warn, used_tls, conf = do_cget(
              host, port, called_ae, calling_ae,
              dicom.SOP_CLASS.PATIENT_ROOT_QR_GET, build_tags("patient"),
              level, max_pdu, timeout_s, save_dir, max_instances, add_part10,
              tls, used_names, study.sop_classes)
          tls = used_tls
          if conf then any_dicom = true end
        end

        results[#results + 1] = {
          study_uid = study.study_uid, patient_name = study.patient_name,
          patient_id = study.patient_id, saved = saved, errors = errs,
          total_bytes = bytes, cget_err = cget_err, cget_warn = cget_warn,
        }
        grand_saved = grand_saved + saved
        grand_bytes = grand_bytes + bytes
        grand_errors = grand_errors + errs
      end
    end
  end)

  if study_uid and study_uid ~= "" then
    out["Studies"] = "1 (specified via study_uid)"
  elseif not studies then
    out["Error"] = "C-FIND discovery failed: " .. tostring(disc_err)
    if any_dicom then mark_dicom_port(host, port, tls) end
    return out
  elseif #studies == 0 then
    out["Result"] = "No studies found "
        .. "(server may require specific AE title or filter)"
    if any_dicom then mark_dicom_port(host, port, tls) end
    return out
  else
    out["Studies discovered"] = string.format("%d (via C-FIND, %s)", #studies,
        info_model == "patient" and "Patient Root" or "Study Root")
  end

  local study_lines, cget_errors = {}, 0
  for _, r in ipairs(results) do
    local uid = (#r.study_uid > 40)
        and (r.study_uid:sub(1, 20) .. "..." .. r.study_uid:sub(-16))
        or r.study_uid
    local line = string.format("Study %s - %s", uid, r.patient_name)
    if r.patient_id ~= "" then line = line .. " (" .. r.patient_id .. ")" end
    study_lines[#study_lines + 1] = line
    if r.saved > 0 then
      study_lines[#study_lines + 1] = string.format(
          "  Saved: %s (%s)", inst_label(r.saved), fmt_bytes(r.total_bytes))
    end
    if r.cget_warn then
      study_lines[#study_lines + 1] = "  Warning: " .. r.cget_warn
    end
    if r.errors > 0 then
      study_lines[#study_lines + 1] = string.format(
          "  Errors: %s failed to save", inst_label(r.errors))
    end
    if r.cget_err then
      study_lines[#study_lines + 1] = "  Error: " .. r.cget_err
      cget_errors = cget_errors + 1
    elseif r.saved == 0 and r.errors == 0 then
      study_lines[#study_lines + 1] =
          "  No instances retrieved (C-GET may not be supported)"
    end
  end
  out["Retrieved"] = study_lines
  out["Total"] = string.format("%s, %s saved to %s",
      inst_label(grand_saved), fmt_bytes(grand_bytes), save_dir)
  if grand_errors > 0 then
    out["Errors"] = string.format("%s failed to save",
        inst_label(grand_errors))
  end
  if grand_saved > 0 then
    out["WARNING"] = "Patient data downloaded without authentication"
  elseif cget_errors == 0 and #studies > 0 then
    out["Note"] = "Studies found but no instances retrieved. Server may not "
        .. "support C-GET (try C-MOVE instead), or storage SOP classes were "
        .. "rejected."
  end
  if any_dicom then mark_dicom_port(host, port, tls) end
  return out
end
