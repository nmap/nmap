description = [[
Attempts to discover DICOM servers (Service Class Providers) by sending an
A-ASSOCIATE request and checking for an accept or explicit reject response.
Reports whether the server enforces a Called Application Entity Title (AET)
allowlist and, when run standalone, summarizes its implementation identity.

When an association is rejected because of an unrecognized Called AET, the
script reports "Called AET check enabled"; valid AETs can be discovered
with <code>dicom-brute</code>. When run alongside <code>dicom-info</code>
(such as in <code>-sC</code>), it reuses the cached association result to
avoid a second connection and duplicate fingerprinting output. Use
<code>-v</code> for raw Implementation Class UID and Version Name.
]]

---
-- @usage nmap -p 4242 --script dicom-ping <target>
-- @usage nmap -sV --script dicom-ping <target>
-- @usage nmap -p 2762 --script dicom-ping <target>
-- @usage nmap -v --script dicom-ping <target>
--
-- @output
-- PORT     STATE SERVICE REASON
-- 4242/tcp open  dicom   syn-ack
-- | dicom-ping:
-- |   dicom: DICOM Service Provider discovered!
-- |_  config: Called AET check enabled
--
-- @output
-- PORT     STATE SERVICE REASON
-- 4242/tcp open  dicom   syn-ack
-- | dicom-ping:
-- |   dicom: DICOM Service Provider discovered!
-- |   config: Any AET is accepted (Insecure)
-- |_  implementation: Orthanc 1.12.4
--
-- @xmloutput
-- <elem key="dicom">DICOM Service Provider discovered!</elem>
-- <elem key="config">Any AET is accepted (Insecure)</elem>
-- <elem key="implementation">Orthanc 1.12.4</elem>
--
-- @see dicom-info.nse
-- @see dicom-brute.nse
---

author = {
  "Paulino Calderon <calderon()calderonpale.com>",
  "Tyler M <tmart234()gmail.com>",
  "Nichelle Gilbert <nich.gilbert()gmail.com>",
}
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "default", "safe", "auth"}
dependencies = {"dicom-info"}

local dicom     = require "dicom"
local nmap      = require "nmap"
local shortport = require "shortport"
local stdnse    = require "stdnse"
local string    = require "string"

local VERIFICATION_PC = {
  abstract_syntax = dicom.SOP_CLASS.VERIFICATION,
  transfer_syntaxes = {
    dicom.TRANSFER_SYNTAX.IMPLICIT_LE,
    dicom.TRANSFER_SYNTAX.EXPLICIT_LE,
  },
}

portrule = shortport.port_or_service(
  {104, 2345, 2761, 2762, 4242, 11112}, {"dicom", "dicom-tls"}, "tcp", "open")

action = function(host, port)
  local out = stdnse.output_table()
  local called_aet = stdnse.get_script_args("dicom.called_aet")
  local cache_aet = called_aet
      or stdnse.get_script_args("dicom-info.called_ae")
  local is_tls = dicom.tls_enabled(port)

  local cached = dicom.get_cached_assoc(host, port, cache_aet)
  local ok, err, _, info
  if cached then
    ok, err, info = cached.ok, cached.err, cached.info
  else
    ok, err, _, info = dicom.associate_extended(
        host, port, nil, called_aet, { VERIFICATION_PC })
  end
  local used_aet = cached and cached.called_aet or called_aet

  if not ok then
    stdnse.debug1("dicom-ping: association failed: %s",
        type(err) == "table" and err.err or tostring(err))

    if type(err) == "table" then
      if not cached then
        port.version.name = (info and info.tls or is_tls)
            and "dicom-tls" or "dicom"
        nmap.set_port_version(host, port)
      end
      out.dicom = "DICOM Service Provider discovered!"
      if err.source == 3 then
        out.config = string.format("Association rejected: SCP busy (%s)",
            err.reason_text or "?")
      elseif not used_aet or used_aet == "ANY-SCP" then
        out.config = "Called AET check enabled"
      else
        out.config = string.format("Association Rejected (Tried AET: %s)",
            used_aet)
      end
      return out
    end

    if not cached and info and info.mtls then
      out.dicom = "TLS endpoint detected, but DICOM association failed."
      out.tls_hint = "Server likely requires Mutual TLS (mTLS) "
          .. "with valid client certificates."
      out.error = tostring(err or "")
      local cur = port.version and port.version.name
      if not cur or cur == "" or cur == "unknown"
          or cur == "dicom" or cur == "dicom-tls" then
        port.version.name = "dicom-tls"
        nmap.set_port_version(host, port)
      end
      return out
    end

    return nil
  end

  out.dicom = "DICOM Service Provider discovered!"
  if not used_aet or used_aet == "ANY-SCP" then
    out.config = "Any AET is accepted (Insecure)"
  else
    out.config = string.format("Called AET accepted (used: %s)", used_aet)
  end

  -- When dicom-info already populated fingerprinting and port.version, keep
  -- dicom-ping to its classic 2-line discovery/AET summary.
  if cached then
    return out
  end

  local uid, impl_ver = info.impl_uid, info.impl_version
  local _, vendor, clean_ver, device_vendor =
      dicom.resolve_vendor_info(impl_ver, uid)
  local impl
  if vendor then
    port.version.product = vendor
    if clean_ver then port.version.version = clean_ver end
    impl = vendor .. (clean_ver and (" " .. clean_ver) or "")
    if device_vendor then
      impl = impl .. " (device: " .. device_vendor .. ")"
      port.version.extrainfo = "Device: " .. device_vendor
    end
  elseif device_vendor then
    port.version.product = device_vendor
    if clean_ver then port.version.version = clean_ver end
    impl = device_vendor .. (clean_ver and (" " .. clean_ver) or "")
  elseif impl_ver then
    impl = impl_ver
  elseif uid then
    impl = string.format("Unknown (%s)", uid)
  end

  if impl then out.implementation = impl end
  if info.tls then
    out.tls = "DICOM over TLS"
  elseif tonumber(port.number) == 2762 then
    out.tls_hint = "Warning: Plaintext DICOM detected on IANA TLS port"
  end

  port.version.name = info.tls and "dicom-tls" or "dicom"
  nmap.set_port_version(host, port)

  if nmap.verbosity() > 1 then
    if uid then out.impl_class_uid = uid end
    if impl_ver and impl_ver ~= clean_ver then
      out.impl_version_name = impl_ver
    end
  end

  return out
end
