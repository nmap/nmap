description = [[
Enumerates studies, series, and instances on a DICOM Service Class Provider
(SCP) using read-only C-FIND queries.

By default, queries descend to <code>SERIES</code> level and request
<code>NumberOfSeriesRelatedInstances</code> (0020,1209) so per-series
image counts appear without issuing per-instance queries. Query volume and
output are bounded (25 results per query, 50 sub-queries, and 40 listing
lines by default; use <code>-v</code> to expand), and associations are
serialized per host and reused across queries.

Use <code>dicom-get</code> to retrieve DICOM instances via C-GET.
]]

---
-- @usage
-- nmap -p 4242 --script dicom-cfind-ls <target>
-- @usage
-- nmap -p 4242 --script dicom-cfind-ls \
--   --script-args dicom-cfind-ls.called_ae=ORTHANC,dicom-cfind-ls.level=IMAGE \
--   <target>
-- @usage
-- nmap -p 4242 --script dicom-cfind-ls \
--   --script-args dicom-cfind-ls.private_tags='00091001:LO;00291010:OB' \
--   <target>
--
-- @args dicom-cfind-ls.called_ae     Target AE Title (default: dicom.called_aet
--                                    or "ANY-SCP").
-- @args dicom-cfind-ls.calling_ae    Our AE Title (default: dicom.calling_aet
--                                    or "FINDSCU").
-- @args dicom-cfind-ls.level         Deepest query level: PATIENT, STUDY,
--                                    SERIES (default), or IMAGE (auto-selected
--                                    when private_tags is set).
-- @args dicom-cfind-ls.max_results   Maximum results per query (default: 25).
-- @args dicom-cfind-ls.timeout       Response timeout time spec (default: 10s).
-- @args dicom-cfind-ls.max_pdu       Max PDU length in bytes (default: 16384).
-- @args dicom-cfind-ls.patient_name  Filter by PatientName (default: "*").
-- @args dicom-cfind-ls.patient_id    Filter by PatientID (default: all).
-- @args dicom-cfind-ls.study_date    Filter by StudyDate (YYYYMMDD or range).
-- @args dicom-cfind-ls.modality      Filter by Modality (CT, MR, etc.).
-- @args dicom-cfind-ls.private_tags  Optional private return keys to request as
--                                    "GGGGEEEE[:VR];..." (auto-reserves Private
--                                    Creator).
-- @args dicom-cfind-ls.info_model    "study" (default, falls back to "patient")
--                                    or "patient".
--
-- @output
-- PORT     STATE SERVICE
-- 4242/tcp open  dicom
-- | dicom-cfind-ls:
-- |   DICOM Q/R Results: (Study Root, FIND)
-- |   Patients: 2
-- |   Studies: 3
-- |   Series: 4
-- |   Instances: 47
-- |   Listing:
-- |     [Patient] John Doe (ID: PATIENT001)
-- |       [Study] 20250115 - CT Abdomen (CT) 1.2.3.4.5.1
-- |         [Series] #1 CT (30 images) 1.2.3.4.5.1.1
-- |       [Study] 20250320 - MR Brain (MR) 1.2.3.4.5.2
-- |         [Series] #1 MR (15 images) 1.2.3.4.5.2.1
-- |     [Patient] Jane Smith (ID: PATIENT002)
-- |       [Study] 20250210 - CR Chest (CR) 1.2.3.4.5.3
-- |         [Series] #1 CR (2 images) 1.2.3.4.5.3.1
-- |_  WARNING: Patient data accessible without authentication
--
-- @xmloutput
-- <elem key="DICOM Q/R Results">(Study Root, FIND)</elem>
-- <elem key="Patients">2</elem>
-- <elem key="Studies">3</elem>
-- <elem key="Series">4</elem>
-- <elem key="Instances">47</elem>
-- <table key="Listing">
--   <elem>[Patient] John Doe (ID: PATIENT001)</elem>
--   <elem>  [Study] 20250115 - CT Abdomen (CT) 1.2.3.4.5.1</elem>
--   <elem>    [Series] #1 CT (30 images) 1.2.3.4.5.1.1</elem>
-- </table>
-- <elem key="WARNING">Patient data accessible without authentication</elem>
--
-- @see dicom-info.nse
-- @see dicom-ping.nse
-- @see dicom-brute.nse
-- @see dicom-get.nse
---

author = {
  "Paulino Calderon <paulino()calderonpale.com>",
  "Tyler M <tmart234()gmail.com>",
}
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

local dicom     = require "dicom"
local math      = require "math"
local nmap      = require "nmap"
local shortport = require "shortport"
local stdnse    = require "stdnse"
local string    = require "string"

local TS = dicom.TRANSFER_SYNTAX

local VALID_LEVELS = {
  PATIENT = true, STUDY = true, SERIES = true, IMAGE = true,
}
local MAX_CANCEL_DRAIN          = 64
local DEFAULT_MAX_RESULTS       = 25
local DEFAULT_MAX_SUBQUERIES    = 50
local VERBOSE_MAX_SUBQUERIES    = 500
local DEFAULT_MAX_LISTING_LINES = 40
local DEFAULT_RETRIES           = 2

local CFIND_TS = { TS.EXPLICIT_LE, TS.IMPLICIT_LE, TS.EXPLICIT_BE }

local function tag(g, e, vr, val)
  return { group = g, elem = e, vr = vr, value = val or "" }
end

portrule = shortport.port_or_service(
  {104, 2345, 2761, 2762, 4242, 11112}, {"dicom", "dicom-tls"}, "tcp", "open")

-----------------------------------------------------------------------
-- HELPERS
-----------------------------------------------------------------------

local function get_arg(key, default)
  local v = stdnse.get_script_args("dicom-cfind-ls." .. key)
  if v == nil or type(v) == "boolean" then return default end
  return v
end

local function first_nonempty(...)
  for i = 1, select("#", ...) do
    local v = select(i, ...)
    if v and v ~= "" then return v end
  end
  return ""
end

local function effective_max_pdu(server_max_pdu, client_max_pdu)
  if server_max_pdu and server_max_pdu > 0 then
    return math.min(server_max_pdu, client_max_pdu)
  end
  return client_max_pdu
end

-- Build explicit private query tags, auto-reserving Private Creator (gggg,00xx)
-- when a private data element (gggg,xxee) is requested.
local function build_private_query_tags(priv_arg)
  if not priv_arg or priv_arg == "" then return {} end
  local parsed = dicom.parse_tag_spec(priv_arg)
  local creators_seen = {}
  for _, t in ipairs(parsed) do
    if dicom.is_private_tag(t.group)
        and t.elem >= 0x0010 and t.elem <= 0x00FF then
      creators_seen[string.format("%04X,%04X", t.group, t.elem)] = true
    end
  end
  local out = {}
  for _, t in ipairs(parsed) do
    if dicom.is_private_tag(t.group) and t.elem >= 0x1000 then
      local c_elem = math.floor(t.elem / 0x100)
      local c_key  = string.format("%04X,%04X", t.group, c_elem)
      if not creators_seen[c_key] then
        creators_seen[c_key] = true
        out[#out + 1] = tag(t.group, c_elem, "LO")
      end
    end
    out[#out + 1] = t
  end
  return out
end

-- Return a new tag list combining base and extra without duplicates.
local function combine_tags(base, extra)
  local out, seen = {}, {}
  for _, t in ipairs(base) do
    seen[string.format("%04X,%04X", t.group, t.elem)] = true
    out[#out + 1] = t
  end
  for _, t in ipairs(extra or {}) do
    local k = string.format("%04X,%04X", t.group, t.elem)
    if not seen[k] then
      seen[k] = true
      out[#out + 1] = t
    end
  end
  return out
end

local function format_private_lines(priv_list, indent)
  local out = {}
  for _, p in ipairs(priv_list or {}) do
    if p.is_creator then
      out[#out + 1] = string.format("%s[PrivateCreator %s] %s",
          indent, p.tag, p.value)
    elseif p.creator then
      out[#out + 1] = string.format("%s[Private %s (%s)] %s",
          indent, p.tag, p.creator, p.value)
    else
      out[#out + 1] = string.format("%s[Private %s] %s",
          indent, p.tag, p.value)
    end
  end
  return out
end

local function hexdump(label, data)
  if data and #data > 0 and nmap.debugging() >= 2 then
    stdnse.debug2("%s (%dB): %s", label, #data, stdnse.tohex(data))
  end
end

-----------------------------------------------------------------------
-- REUSABLE C-FIND SESSION
-----------------------------------------------------------------------

local CfindSession = {}
CfindSession.__index = CfindSession

function CfindSession.new(host, port, called_ae, calling_ae, find_sop,
    max_pdu, timeout_s, tls)
  return setmetatable({
    host            = host,
    port            = port,
    called_ae       = called_ae,
    calling_ae      = calling_ae,
    find_sop        = find_sop,
    max_pdu         = max_pdu,
    timeout_s       = timeout_s,
    tls             = tls,
    sock            = nil,
    pctx_id         = nil,
    ts              = nil,
    eff_max         = max_pdu,
    carry           = "",
    msg_id          = 0,
    dicom_confirmed = false,
    -- Sticky fallback state avoids repeating A-ABORT storms across queries.
    skip_private    = false,
    minimal_levels  = {},
  }, CfindSession)
end

function CfindSession:drop(send_abort)
  if self.sock then
    if send_abort then
      dicom.do_abort(self.sock)
    else
      pcall(self.sock.close, self.sock)
    end
    self.sock = nil
  end
  self.pctx_id = nil
  self.carry = ""
end

function CfindSession:release()
  if self.sock then
    dicom.do_release(self.sock, 3)
    self.sock = nil
  end
  self.pctx_id = nil
  self.carry = ""
end

function CfindSession:ensure_open()
  if self.sock then return true end
  local ok, sock, pctxs, server_max_pdu = dicom.do_associate(
      self.host, self.port, self.called_ae, self.calling_ae,
      { self.find_sop }, self.max_pdu, self.timeout_s, CFIND_TS,
      nil, self.tls, DEFAULT_RETRIES)
  local err_s = not ok and tostring(sock) or nil
  if not ok and not self.tls and stdnse.get_script_args("dicom.tls") == nil
      and (err_s == "UNEXPECTED_PDU(0x15)"
          or err_s == "UNEXPECTED_PDU(0x16)") then
    stdnse.debug1("C-FIND: TLS record on plaintext; retrying TLS")
    self.tls = true
    ok, sock, pctxs, server_max_pdu = dicom.do_associate(
        self.host, self.port, self.called_ae, self.calling_ae,
        { self.find_sop }, self.max_pdu, self.timeout_s, CFIND_TS,
        nil, true, DEFAULT_RETRIES)
    err_s = not ok and tostring(sock) or nil
  end
  if not ok then
    if err_s:find("^REJECT%(") or err_s == "A-ABORT" then
      self.dicom_confirmed = true
    end
    return false, err_s
  end

  self.dicom_confirmed = true
  local pctx_id = dicom.pick_accepted_pctx(pctxs)
  if not pctx_id then
    dicom.do_release(sock, 3)
    return false, "NO_ACCEPTED_PCTX"
  end

  self.sock    = sock
  self.pctx_id = pctx_id
  self.ts      = dicom.get_accepted_ts(pctxs, pctx_id) or TS.EXPLICIT_LE
  self.eff_max = effective_max_pdu(server_max_pdu, self.max_pdu)
  self.carry   = ""
  self.msg_id  = 0
  return true
end

function CfindSession:query_once(query_tags, level, max_results)
  local was_reused = (self.sock ~= nil)
  local ok, err = self:ensure_open()
  if not ok then return false, err end

  self.msg_id = (self.msg_id % 65535) + 1
  local cur_msg_id = self.msg_id

  stdnse.debug1("C-FIND: level=%s msg_id=%d pctx_id=%d TS=%s tags=%d",
      level, cur_msg_id, self.pctx_id, self.ts, #query_tags)

  local cmd_bytes = dicom.build_cfind_rq(cur_msg_id, self.find_sop)
  local ds_bytes  = dicom.build_cfind_dataset(level, query_tags, self.ts)
  hexdump("C-FIND command set", cmd_bytes)
  hexdump("C-FIND dataset", ds_bytes)

  local sent_ok = dicom.send_dimse(
      self.sock, self.pctx_id, cmd_bytes, ds_bytes, self.eff_max)
  if not sent_ok then
    self:drop(false)
    if was_reused then
      return self:query_once(query_tags, level, max_results)
    end
    return false, "Failed to send C-FIND DIMSE message"
  end

  local results, count, cancelled, drain_count = {}, 0, false, 0
  while true do
    local pdu_type, cmd_elems, resp_ds_bytes, raw
    pdu_type, cmd_elems, resp_ds_bytes, raw, self.carry =
        dicom.recv_dimse(self.sock, self.timeout_s, self.carry)

    if not pdu_type then
      stdnse.debug1("C-FIND recv error: %s", tostring(raw))
      if was_reused and count == 0 and tostring(raw) == "CONNECTION_RESET" then
        self:drop(false)
        return self:query_once(query_tags, level, max_results)
      end
      self:drop(true)
      if #results > 0 then return true, results end
      return false, tostring(raw)
    end

    if pdu_type == dicom.PDU_CODES.ABORT then
      stdnse.debug1("C-FIND: received A-ABORT (tags=%d, level=%s)",
          #query_tags, level)
      hexdump("A-ABORT PDU", raw)
      self:drop(false)
      if #results > 0 then return true, results end
      return false, "A-ABORT"
    end

    if pdu_type ~= dicom.PDU_CODES.DATA then
      stdnse.debug1("C-FIND: unexpected PDU type 0x%02X", pdu_type)
      self:drop(true)
      if #results > 0 then return true, results end
      return false, string.format("UNEXPECTED_PDU(0x%02X)", pdu_type)
    end

    local st = cmd_elems and cmd_elems["0000,0900"]
        and cmd_elems["0000,0900"].value or 0xFFFF

    if st == dicom.STATUS.PENDING or st == dicom.STATUS.PENDING_WARN then
      if not cancelled then
        if #resp_ds_bytes > 0 then
          local ds_elems = dicom.parse_dataset(resp_ds_bytes, self.ts)
          if ds_elems then
            results[#results + 1] = ds_elems
            count = count + 1
            if count >= max_results then
              stdnse.debug1("C-FIND: max_results (%d) reached; C-CANCEL-RQ",
                  max_results)
              dicom.send_dimse(self.sock, self.pctx_id,
                  dicom.build_ccancel_rq(cur_msg_id), nil, self.eff_max)
              cancelled = true
            end
          end
        end
      else
        drain_count = drain_count + 1
        if drain_count >= MAX_CANCEL_DRAIN then
          stdnse.debug1("C-FIND: SCP ignored C-CANCEL-RQ after %d PDUs",
              drain_count)
          self:drop(true)
          return true, results
        end
      end
    elseif st == dicom.STATUS.SUCCESS or st == dicom.STATUS.CANCEL
        or (st >= 0xB000 and st <= 0xBFFF) then
      stdnse.debug1("C-FIND: finished (status=0x%04X) -- %d results",
          st, #results)
      break
    else
      stdnse.debug1("C-FIND: failure status 0x%04X -- stopping", st)
      if #results > 0 then return true, results end
      return false, string.format("DIMSE_STATUS(0x%04X)", st)
    end
  end
  return true, results
end

local function is_tag_reject(err_s)
  return err_s == "A-ABORT"
      or err_s:find("^DIMSE_STATUS%(0xA9") ~= nil
      or err_s:find("^DIMSE_STATUS%(0xC") ~= nil
end

-- Execute a C-FIND query with sticky 2-step fallback:
--   1. standard + private tags (if priv_tags non-empty and not skipped)
--   2. standard tags (if level not downgraded to minimal)
--   3. minimal tags (preserving all user match filters)
function CfindSession:query(std_tags, level, max_results, min_tags, priv_tags)
  local tiers = {}
  local has_priv = priv_tags and #priv_tags > 0 and not self.skip_private
  if not self.minimal_levels[level] then
    if has_priv then
      tiers[#tiers + 1] = {
        kind = "priv", tags = combine_tags(std_tags, priv_tags),
      }
    end
    tiers[#tiers + 1] = { kind = "std", tags = std_tags }
  elseif has_priv then
    tiers[#tiers + 1] = {
      kind = "priv", tags = combine_tags(min_tags or std_tags, priv_tags),
    }
  end
  if min_tags and (#tiers == 0 or #min_tags < #tiers[#tiers].tags) then
    tiers[#tiers + 1] = { kind = "min", tags = min_tags }
  end

  local last_err, used_fb = nil, false
  for idx, tier in ipairs(tiers) do
    local ok, results = self:query_once(tier.tags, level, max_results)
    if ok then
      return true, results, used_fb or (tier.kind == "min")
    end
    last_err = results
    local err_s = tostring(results or "")
    if idx < #tiers and is_tag_reject(err_s) then
      used_fb = true
      if tier.kind == "priv" then
        self.skip_private = true
        stdnse.debug1("C-FIND: %s with private tags at %s; disabling private",
            err_s, level)
      elseif tier.kind == "std" then
        self.minimal_levels[level] = true
        stdnse.debug1("C-FIND: %s with %d tags at %s; downgrading to minimal",
            err_s, #tier.tags, level)
      end
    else
      break
    end
  end
  return false, last_err, used_fb
end

-----------------------------------------------------------------------
-- MAIN ACTION
-----------------------------------------------------------------------

action = function(host, port)
  local called_ae = tostring(get_arg("called_ae",
      stdnse.get_script_args("dicom.called_aet") or "ANY-SCP"))
  local calling_ae = tostring(get_arg("calling_ae",
      stdnse.get_script_args("dicom.calling_aet") or "FINDSCU"))
  if #called_ae > 16 or #calling_ae > 16 then
    local out = stdnse.output_table()
    out["Error"] = "Called/Calling AE Title must be at most 16 bytes."
    return out
  end

  local priv_tags = build_private_query_tags(get_arg("private_tags", nil))

  local explicit_level = get_arg("level", nil)
  local default_level = (#priv_tags > 0) and "IMAGE" or "SERIES"
  local max_level = tostring(explicit_level or default_level):upper()
  if not VALID_LEVELS[max_level] then
    stdnse.debug1("Unknown level %q; defaulting to %s",
        max_level, default_level)
    max_level = default_level
  end

  local max_results = math.max(1, math.floor(
      tonumber(get_arg("max_results", DEFAULT_MAX_RESULTS))
      or DEFAULT_MAX_RESULTS))

  local timeout_s = 10
  local timeout_arg = get_arg("timeout", nil)
  if timeout_arg ~= nil then
    local parsed, terr = stdnse.parse_timespec(tostring(timeout_arg))
    if parsed and parsed > 0 then
      timeout_s = parsed
    else
      stdnse.debug1("Invalid timeout %q (%s); using 10s",
          tostring(timeout_arg), tostring(terr))
    end
  end

  local max_pdu = math.max(512, math.floor(
      tonumber(get_arg("max_pdu", 16384)) or 16384))
  local pat_name   = tostring(get_arg("patient_name", "*"))
  local pat_id     = tostring(get_arg("patient_id",   ""))
  local study_date = tostring(get_arg("study_date",   ""))
  local modality   = tostring(get_arg("modality",     ""))
  local explicit_model = get_arg("info_model", nil)
  local info_model = tostring(explicit_model or "study"):lower()

  local is_tls   = dicom.tls_enabled(port)
  local verbose  = nmap.verbosity() > 1
  local debug_on = nmap.debugging() > 0
  local max_subqueries = (verbose or debug_on)
      and VERBOSE_MAX_SUBQUERIES or DEFAULT_MAX_SUBQUERIES

  local find_sop
  if info_model == "patient" or max_level == "PATIENT" then
    info_model = "patient"
    find_sop = dicom.SOP_CLASS.PATIENT_ROOT_QR_FIND
  else
    info_model = "study"
    find_sop = dicom.SOP_CLASS.STUDY_ROOT_QR_FIND
  end

  local run_ok, run_err, used_fallback, patients, patient_order,
        study_count, series_count, instance_count, dicom_confirmed,
        subquery_capped =
    dicom.with_host_lock(host, function()
      local sess = CfindSession.new(host, port, called_ae, calling_ae,
          find_sop, max_pdu, timeout_s, is_tls)

      -- Build STUDY-level standard + minimal tags. User-supplied study_date
      -- and modality filters ALWAYS live in base so fallback never strips
      -- filters and widens PHI queries.
      local function build_study_tags(for_patient_id)
        local base = (info_model == "patient")
            and {
              tag(0x0010, 0x0020, "LO", for_patient_id),
              tag(0x0020, 0x000D, "UI"),
            }
            or {
              tag(0x0010, 0x0010, "PN", pat_name),
              tag(0x0010, 0x0020, "LO", pat_id),
              tag(0x0020, 0x000D, "UI"),
            }
        if study_date ~= "" then
          base[#base + 1] = tag(0x0008, 0x0020, "DA", study_date)
        end
        if modality ~= "" then
          base[#base + 1] = tag(0x0008, 0x0061, "CS", modality)
        end

        local extra = {
          tag(0x0008, 0x0020, "DA", study_date),
          tag(0x0008, 0x0061, "CS", modality),
          tag(0x0008, 0x1030, "LO"),
        }
        if info_model == "study" then
          extra[#extra + 1] = tag(0x0010, 0x0030, "DA")
          extra[#extra + 1] = tag(0x0010, 0x0040, "CS")
        end
        return combine_tags(base, extra), base
      end

      local pats, pat_order = {}, {}
      local st_count, sr_count, inst_count = 0, 0, 0
      local any_fallback, anon_counter, subqueries, capped = false, 0, 0, false

      local function take_subquery()
        if subqueries >= max_subqueries then
          capped = true
          return false
        end
        subqueries = subqueries + 1
        return true
      end

      local function ensure_patient(pid_raw, pname_raw, psex, pdob, ppriv)
        local pid = first_nonempty(pid_raw, "UNKNOWN")
        local pname = first_nonempty(pname_raw, "UNKNOWN")
        local pkey = pid
        if pid == "UNKNOWN" then
          if pname ~= "UNKNOWN" then
            pkey = "UNKNOWN|" .. pname
          else
            anon_counter = anon_counter + 1
            pkey = "UNKNOWN#" .. tostring(anon_counter)
          end
        end
        if not pats[pkey] then
          pats[pkey] = {
            id = pid, name = pname, sex = psex or "", dob = pdob or "",
            private_tags = ppriv or {}, studies = {},
          }
          pat_order[#pat_order + 1] = pkey
        end
        return pats[pkey]
      end

      local function add_study(pat, s)
        pat.studies[#pat.studies + 1] = {
          uid          = s["0020,000D"] or "",
          date         = s["0008,0020"] or "",
          description  = s["0008,1030"] or "",
          modality     = first_nonempty(s["0008,0060"], s["0008,0061"]),
          private_tags = dicom.extract_private_tags(s),
          series       = {},
        }
        st_count = st_count + 1
      end

      local function run_top_query()
        if info_model == "patient" then
          local base_pat = {
            tag(0x0010, 0x0010, "PN", pat_name),
            tag(0x0010, 0x0020, "LO", pat_id),
          }
          local std_pat = combine_tags(base_pat, {
            tag(0x0010, 0x0030, "DA"), tag(0x0010, 0x0040, "CS"),
          })
          local ok, rows, fb = sess:query(
              std_pat, "PATIENT", max_results, base_pat, priv_tags)
          if not ok then return false, rows end
          if fb then any_fallback = true end
          for _, p in ipairs(rows) do
            ensure_patient(p["0010,0020"], p["0010,0010"],
                p["0010,0040"], p["0010,0030"],
                dicom.extract_private_tags(p))
          end
          if max_level ~= "PATIENT" then
            for _, pkey in ipairs(pat_order) do
              local pat = pats[pkey]
              if pat.id ~= "UNKNOWN" then
                if not take_subquery() then break end
                local stags, sbase = build_study_tags(pat.id)
                local sok, srows, sfb = sess:query(
                    stags, "STUDY", max_results, sbase, priv_tags)
                if sfb then any_fallback = true end
                if sok and srows then
                  for _, s in ipairs(srows) do add_study(pat, s) end
                end
              end
            end
          end
          return true
        end

        local stags, sbase = build_study_tags("")
        local ok, rows, fb = sess:query(
            stags, "STUDY", max_results, sbase, priv_tags)
        if not ok and (rows == "NO_ACCEPTED_PCTX"
            or rows == "DIMSE_STATUS(0x0122)") and not explicit_model then
          stdnse.debug1("C-FIND: Study Root unavailable (%s); trying Patient",
              tostring(rows))
          info_model = "patient"
          find_sop = dicom.SOP_CLASS.PATIENT_ROOT_QR_FIND
          sess:drop(false)
          sess.find_sop = find_sop
          sess.skip_private = false
          sess.minimal_levels = {}
          return run_top_query()
        end
        if not ok then return false, rows end
        if fb then any_fallback = true end
        for _, s in ipairs(rows) do
          local pat = ensure_patient(s["0010,0020"], s["0010,0010"],
              s["0010,0040"], s["0010,0030"], {})
          add_study(pat, s)
        end
        return true
      end

      local top_ok, top_err = run_top_query()
      if not top_ok then
        is_tls = sess.tls
        sess:release()
        return false, top_err, any_fallback, pats, pat_order,
            st_count, sr_count, inst_count, sess.dicom_confirmed, capped
      end

      -- SERIES-level C-FIND (requests 0020,1209 NumberOfSeriesRelatedInstances)
      if (max_level == "SERIES" or max_level == "IMAGE") and not capped then
        for _, pkey in ipairs(pat_order) do
          local pat = pats[pkey]
          for _, study in ipairs(pat.studies) do
            if capped then break end
            if study.uid ~= "" then
              if not take_subquery() then break end
              local min_series = {
                tag(0x0020, 0x000D, "UI", study.uid),
                tag(0x0020, 0x000E, "UI"),
              }
              if info_model == "patient" and pat.id ~= "UNKNOWN" then
                min_series[#min_series + 1] = tag(0x0010, 0x0020, "LO", pat.id)
              end
              local std_series = combine_tags(min_series, {
                tag(0x0008, 0x0060, "CS"), tag(0x0008, 0x103E, "LO"),
                tag(0x0020, 0x0011, "IS"), tag(0x0020, 0x1209, "IS"),
              })
              local sok, series_list, sfb = sess:query(std_series, "SERIES",
                  max_results, min_series, priv_tags)
              if sfb then any_fallback = true end
              if sok and series_list then
                for _, sr in ipairs(series_list) do
                  local rel_imgs = tonumber(sr["0020,1209"]) or 0
                  study.series[#study.series + 1] = {
                    uid          = sr["0020,000E"] or "",
                    modality     = sr["0008,0060"] or "",
                    description  = sr["0008,103E"] or "",
                    number       = sr["0020,0011"] or "",
                    private_tags = dicom.extract_private_tags(sr),
                    instances    = {},
                    num_images   = rel_imgs,
                  }
                  sr_count = sr_count + 1
                  if max_level == "SERIES" then
                    inst_count = inst_count + rel_imgs
                  end
                end
              end
            end
          end
          if capped then break end
        end
      end

      -- IMAGE-level C-FIND
      if max_level == "IMAGE" and not capped then
        for _, pkey in ipairs(pat_order) do
          local pat = pats[pkey]
          for _, study in ipairs(pat.studies) do
            for _, series in ipairs(study.series) do
              if capped then break end
              if series.uid ~= "" then
                if not take_subquery() then break end
                local min_img = {
                  tag(0x0008, 0x0016, "UI"), tag(0x0008, 0x0018, "UI"),
                  tag(0x0020, 0x000D, "UI", study.uid),
                  tag(0x0020, 0x000E, "UI", series.uid),
                }
                if info_model == "patient" and pat.id ~= "UNKNOWN" then
                  min_img[#min_img + 1] = tag(0x0010, 0x0020, "LO", pat.id)
                end
                local std_img = combine_tags(min_img, {
                  tag(0x0020, 0x0013, "IS"),
                })
                local iok, imgs, ifb = sess:query(std_img, "IMAGE",
                    max_results, min_img, priv_tags)
                if ifb then any_fallback = true end
                if iok and imgs then
                  for _, img in ipairs(imgs) do
                    series.instances[#series.instances + 1] = {
                      sop_class    = img["0008,0016"] or "",
                      sop_instance = img["0008,0018"] or "",
                      number       = img["0020,0013"] or "",
                      private_tags = dicom.extract_private_tags(img),
                    }
                    inst_count = inst_count + 1
                  end
                  series.num_images = #series.instances
                end
              end
            end
            if capped then break end
          end
          if capped then break end
        end
      end

      is_tls = sess.tls
      sess:release()
      return true, nil, any_fallback, pats, pat_order,
          st_count, sr_count, inst_count, sess.dicom_confirmed, capped
    end)

  local function mark_dicom_port()
    local cur = port.version and port.version.name
    if not cur or cur == "" or cur == "unknown"
        or cur == "dicom" or cur == "dicom-tls" then
      port.version.name = is_tls and "dicom-tls" or "dicom"
      nmap.set_port_version(host, port)
    end
  end

  local out = stdnse.output_table()
  if not run_ok then
    local err_s = tostring(run_err)
    if not dicom_confirmed
        and not err_s:find("^REJECT%(") and err_s ~= "A-ABORT" then
      stdnse.debug1("C-FIND failed on unconfirmed endpoint: %s", err_s)
      return nil
    end
    mark_dicom_port()
    local dimse_hex = err_s:match("^DIMSE_STATUS%(0x(%x+)%)$")
    if err_s == "NO_ACCEPTED_PCTX" then
      out["Error"] = "No accepted presentation context for C-FIND"
    elseif err_s == "A-ABORT" then
      out["Error"] = string.format(
          "C-FIND aborted by server (A-ABORT; calling_ae='%s', called_ae='%s')",
          calling_ae, called_ae)
    elseif dimse_hex then
      local code = tonumber(dimse_hex, 16) or 0
      if code == 0x0124 then
        out["Error"] = string.format(
            "C-FIND refused: Not Authorized (0x0124; calling_ae='%s', "
            .. "called_ae='%s')", calling_ae, called_ae)
      elseif code == 0x0122 then
        out["Error"] = "C-FIND refused: SOP Class not supported (0x0122)"
      elseif code >= 0xA700 and code <= 0xA7FF then
        out["Error"] = string.format(
            "C-FIND refused: Out of Resources (0x%04X)", code)
      elseif code >= 0xA900 and code <= 0xA9FF then
        out["Error"] = string.format(
            "C-FIND failed: Identifier does not match SOP Class (0x%04X)", code)
      elseif code >= 0xC000 and code <= 0xCFFF then
        out["Error"] = string.format(
            "C-FIND failed: Unable to process (0x%04X; calling_ae='%s')",
            code, calling_ae)
      else
        out["Error"] = string.format(
            "C-FIND refused with DIMSE status 0x%04X", code)
      end
    else
      out["Error"] = string.format("C-FIND failed: %s", err_s)
    end
    return out
  end

  if used_fallback and verbose then
    stdnse.verbose1("C-FIND: server rejected extended tags; used fallback")
  end

  if dicom_confirmed then mark_dicom_port() end

  if #patient_order == 0 then
    out["Result"] = "No studies found (check AE title or filters)"
    return out
  end

  local model_name = info_model == "patient" and "Patient Root" or "Study Root"
  out["DICOM Q/R Results"] = string.format("(%s, FIND)", model_name)
  out["Patients"] = #patient_order
  if study_count > 0 or max_level ~= "PATIENT" then
    out["Studies"] = study_count
  end
  if series_count > 0 then out["Series"] = series_count end
  if instance_count > 0 then out["Instances"] = instance_count end

  local show_sample_insts = verbose or (explicit_level ~= nil)
  local lines = {}
  for _, pkey in ipairs(patient_order) do
    local p = patients[pkey]
    local pline = string.format("[Patient] %s (ID: %s)", p.name, p.id)
    if p.sex ~= "" then pline = pline .. " " .. p.sex end
    if p.dob ~= "" then pline = pline .. " DOB:" .. p.dob end
    lines[#lines + 1] = pline
    for _, pl in ipairs(format_private_lines(p.private_tags, "  ")) do
      lines[#lines + 1] = pl
    end

    for _, study in ipairs(p.studies) do
      local sline = string.format("  [Study] %s",
          study.date ~= "" and study.date or "no-date")
      if study.description ~= "" then
        sline = sline .. " - " .. study.description
      end
      if study.modality ~= "" then
        sline = sline .. " (" .. study.modality .. ")"
      end
      if study.uid ~= "" then sline = sline .. " " .. study.uid end
      lines[#lines + 1] = sline
      for _, pl in ipairs(format_private_lines(study.private_tags, "    ")) do
        lines[#lines + 1] = pl
      end

      for _, series in ipairs(study.series) do
        local srline = string.format("    [Series] #%s %s",
            series.number ~= "" and series.number or "?", series.modality)
        if series.description ~= "" then
          srline = srline .. " - " .. series.description
        end
        if series.num_images > 0 then
          srline = srline .. string.format(" (%d image%s)",
              series.num_images, series.num_images == 1 and "" or "s")
        end
        if series.uid ~= "" then srline = srline .. " " .. series.uid end
        lines[#lines + 1] = srline
        for _, pl in ipairs(
            format_private_lines(series.private_tags, "      ")) do
          lines[#lines + 1] = pl
        end

        for ii, inst in ipairs(series.instances) do
          local show_inst = debug_on or (show_sample_insts and ii <= 5)
              or #inst.private_tags > 0
          if show_inst then
            lines[#lines + 1] = string.format("      [Instance] #%s %s (%s)",
                inst.number ~= "" and tostring(inst.number) or "?",
                tostring(inst.sop_instance), tostring(inst.sop_class))
            for _, pl in ipairs(
                format_private_lines(inst.private_tags, "        ")) do
              lines[#lines + 1] = pl
            end
          elseif show_sample_insts and ii == 6 then
            lines[#lines + 1] = string.format(
                "      ... and %d more instances (use -d for all)",
                #series.instances - 5)
          end
        end
      end
    end
  end

  if not verbose and not debug_on and #lines > DEFAULT_MAX_LISTING_LINES then
    local omitted = #lines - DEFAULT_MAX_LISTING_LINES
    local trimmed = {}
    for i = 1, DEFAULT_MAX_LISTING_LINES do trimmed[i] = lines[i] end
    trimmed[#trimmed + 1] = string.format(
        "... (%d more lines omitted; use -v for full listing)", omitted)
    lines = trimmed
  end
  if subquery_capped then
    lines[#lines + 1] = string.format(
        "... (sub-query cap of %d reached; use -v or narrow filters)",
        max_subqueries)
  end

  out["Listing"] = lines

  if called_ae == "ANY-SCP" and calling_ae == "FINDSCU" then
    out["WARNING"] = "Patient data accessible without authentication"
  else
    out["WARNING"] = string.format(
        "Patient data accessible without user authentication "
        .. "(calling_ae='%s', called_ae='%s')", calling_ae, called_ae)
  end

  return out
end
