local io = require "io"
local ipOps = require "ipOps"
local nmap = require "nmap"
local slaxml = require "slaxml"
local stdnse = require "stdnse"

description = [[
Compares three saved Nmap version scans of a single loopback host before,
during, and after a controlled service presentation change. Reports an SSH,
HTTP, or FTP profile when only the active scan has the corresponding Nmap
product label and the two controls agree on the same open TCP port.

Supply the three local XML files from your own experiment. Alternatively, use
live=1 and a prior normal-state XML file during a version scan of that same
loopback address. The script reads Nmap's existing results and sends no probes.
Live mode reports an observed profile. The three-file comparison also checks
restoration, the recorded Nmap version, and version intensity. Use the same
probe database and settings throughout the experiment. Neither result
establishes whether the underlying service is a honeypot.
]]

---
-- @args service-camouflage-check.normal Path to the normal-state Nmap XML file.
-- @args service-camouflage-check.active Path to the active-state Nmap XML file.
-- @args service-camouflage-check.restored Path to the restored-state Nmap XML file.
-- @args service-camouflage-check.live Set to 1 with only the normal XML to
-- compare the current loopback version scan against that local baseline.
-- @usage
-- nmap -n --script service-camouflage-check --script-args 'service-camouflage-check.normal=normal.xml,service-camouflage-check.active=active.xml,service-camouflage-check.restored=restored.xml'
-- nmap -n -sV -p 2222 --script service-camouflage-check --script-args 'service-camouflage-check.live=1,service-camouflage-check.normal=normal.xml' 127.0.0.1
-- @output
-- Pre-scan script results:
-- | service-camouflage-check:
-- |   status: compared
-- |   changed_ports: 1
-- |   address: 127.0.0.1
-- |   ports:
-- |     2222/tcp:
-- |       status: presentation changed
-- |       normal: ssh (OpenSSH 9.9)
-- |       active: ssh (SSHTroll ssh honeypot)
-- |       restored: ssh (OpenSSH 9.9)
-- |_      profile: SSH

author = "thinksyncs"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"safe"}

local phases = {"normal", "active", "restored"}
local function argument(name)
  return stdnse.get_script_args(SCRIPT_NAME .. "." .. name)
end

-- Preserve the hierarchy of Nmap's own measurements. NSE output inside a
-- <script> element is free-form and must never be interpreted as a measurement.
local children = {
  nmaprun = {host=true, runstats=true}, host = {status=true, address=true, ports=true},
  runstats = {finished=true, hosts=true}, ports = {port=true}, port = {state=true, service=true},
}

local function parse(xml)
  if not xml:match("</nmaprun%s*>%s*$") then error("incomplete Nmap XML", 0) end
  local stack, root = {}, nil
  local parser = slaxml.parser:new({
    startElement = function(name, ns, prefix)
      local node = {name=name}
      local parent = stack[#stack]
      if not parent then
        if root or name ~= "nmaprun" then error("expected a single nmaprun", 0) end
        root, node.attr = node, {}
      elseif parent.attr and children[parent.name] and children[parent.name][name] then
        node.attr = {}
        parent[name] = parent[name] or {}
        table.insert(parent[name], node)
      end
      if node.attr and (ns or prefix) then error("unexpected XML namespace", 0) end
      stack[#stack + 1] = node
    end,
    attribute = function(name, value, ns, prefix)
      local attrs = stack[#stack].attr
      if attrs then
        if attrs[name] or ns or prefix then error("ambiguous XML attribute", 0) end
        attrs[name] = value
      end
    end,
    closeElement = function(name)
      local node = table.remove(stack)
      if not node or node.name ~= name then error("mismatched XML element", 0) end
    end,
  })
  parser:parseSAX(xml)
  if not root or #stack ~= 0 then error("incomplete Nmap XML", 0) end
  return root
end

local function one(node, name)
  local matches = node[name]
  if not matches or #matches ~= 1 then error("expected exactly one " .. name .. " element", 0) end
  return matches[1]
end

local function version_intensity(args)
  -- Nmap quotes arguments containing whitespace and escapes quotes and
  -- backslashes. Omit their contents so option-like text inside paths or
  -- script arguments cannot change the recorded settings.
  args = (args or ""):gsub("\\.", "_"):gsub('"[^"]*"', "_")
  if args:find('"', 1, true) then error("invalid quoting in Nmap arguments", 0) end
  local scanning, intensity, pending = false, 7, false
  for word in args:gmatch("%S+") do
    if pending then
      if not word:match("^%d$") then error("invalid version intensity", 0) end
      intensity, pending = tonumber(word), false
    elseif word == "--" then break
    elseif word == "-A" or word:match("^%-s[a-zA-Z]*V[a-zA-Z]*$") then scanning = true
    elseif word == "--version-intensity" or word == "-version-intensity" then pending = true
    elseif word:match("^%-%-?version%-intensity=%d$") then intensity = tonumber(word:sub(-1))
    elseif word:match("^%-%-?version%-light$") then intensity = 2
    elseif word:match("^%-%-?version%-all$") then intensity = 9
    elseif word:match("^%-%-?ver") and not word:match("^%-%-?version%-trace$") then
      error("unrecognized or abbreviated version option", 0)
    end
  end
  if not scanning or pending then error("expected Nmap version detection (-sV or -A)", 0) end
  return intensity
end

local function loopback(host)
  local address
  for _, item in ipairs(host.address or {}) do
    local a = item.attr
    if a.addrtype ~= "mac" then
      local packed = a.addr and ipOps.ip_to_str(a.addr)
      local ipv4 = packed and #packed == 4 and packed:byte() == 127 and
        a.addrtype == "ipv4" and a.addr == ipOps.str_to_ip(packed)
      local ipv6 = packed == ("\0"):rep(15) .. "\1" and a.addrtype == "ipv6"
      if address or not (ipv4 or ipv6) then error("expected a single loopback IP address", 0) end
      address = ipOps.str_to_ip(packed)
    end
  end
  if not address then error("missing loopback IP address", 0) end
  return address
end

local function measure(path)
  if type(path) ~= "string" or path == "" then error("local XML file path required", 0) end
  local f, err = io.open(path, "rb")
  if not f then error(err, 0) end
  local xml, readerr = f:read("a")
  f:close()
  if not xml then error(readerr, 0) end
  local run = parse(xml)
  if run.attr.scanner ~= "nmap" or not run.attr.version or run.attr.version == "" then
    error("expected a recorded Nmap scanner version", 0)
  end
  local stats, host = one(run, "runstats"), one(run, "host")
  local counts = one(stats, "hosts").attr
  if one(stats, "finished").attr.exit ~= "success" or counts.total ~= "1" or
      counts.up ~= "1" or counts.down ~= "0" or one(host, "status").attr.state ~= "up" then
    error("expected a successful scan of one up host", 0)
  end

  local scan = {address=loopback(host), version=run.attr.version,
                intensity=version_intensity(run.attr.args), ports={}}
  for _, port in ipairs(one(host, "ports").port or {}) do
    if port.attr.protocol == "tcp" then
      local id = tonumber((port.attr.portid or ""):match("^%d+$") or "")
      if not id or id < 1 or id > 65535 or scan.ports[id] then
        error("invalid or duplicate TCP port", 0)
      end
      local state = one(port, "state").attr.state
      local service = port.service and one(port, "service").attr
      scan.ports[id] = {state=state, service=service}
    end
  end
  return scan
end

local profiles = {
  ssh = {label="SSH", product="SSHTroll ssh honeypot", control={ssh=true}},
  ftp = {label="FTP", product="Dionaea honeypot ftpd", control={ftp=true}},
  honeypot = {label="HTTP", product="Dionaea Honeypot httpd", control={http=true, tcpwrapped=true}},
}

local identity = {"name", "product", "version", "extrainfo", "tunnel", "ostype", "devicetype"}
local function same_identity(left, right)
  for _, key in ipairs(identity) do
    if left[key] ~= right[key] then return false end
  end
  return true
end

local function describe(port)
  if not port then return "port absent" end
  if port.state ~= "open" then return port.state or "state unknown" end
  local service = port.service
  if not service or service.method ~= "probed" or not service.name or service.name == "" then
    return "no probed service identity"
  end
  local product = table.concat({service.product or "", service.version or ""}, " "):match("^%s*(.-)%s*$")
  return product ~= "" and ("%s (%s)"):format(service.name, product) or service.name
end

local function probed(port)
  local s = port and port.service
  return s and port.state == "open" and s.method == "probed" and s.name and s.name ~= "" and s
end

local function compare(normal, active, restored, live)
  local row = stdnse.output_table()
  row.status = "inconclusive"
  row.normal = describe(normal)
  row.active = describe(active)
  if not live then row.restored = describe(restored) end
  local before, during, after = probed(normal), probed(active), probed(restored)
  if not before or not during or (not live and not after) then
    row.reason = "need an open TCP port and probed service identity in each scan"
    return row
  end
  if after and not same_identity(before, after) then
    row.reason = "normal and restored service identities differ"
    return row
  end
  local profile = profiles[during.name]
  if not profile or profile.product ~= during.product then
    row.status = "no matching active profile"
  elseif not profile.control[before.name] or
      (before.product or ""):lower():find("honeypot", 1, true) or
      (before.extrainfo or ""):lower():find("honeypot", 1, true) then
    row.reason = "controls do not establish an ordinary service identity for this profile"
  else
    row.status = live and "active profile observed" or "presentation changed"
    row.profile = profile.label
  end
  return row
end

local function result(live)
  local out = stdnse.output_table()
  out.status = "inconclusive"
  out[live and "observed_ports" or "changed_ports"] = 0
  return out
end

local function report(normal, active, restored)
  local live = restored == nil
  local out = result(live)
  local ids = {}
  for _, scan in ipairs({normal, active, restored}) do
    for id in pairs(scan.ports) do ids[id] = true end
  end
  if not next(ids) then
    out.reason = "no individual TCP port observations"
    return out
  end
  out.address = normal.address
  out.ports = stdnse.output_table()
  local ordered = {}
  for id in pairs(ids) do ordered[#ordered + 1] = id end
  table.sort(ordered)
  for _, id in ipairs(ordered) do
    local row = compare(normal.ports[id], active.ports[id], restored and restored.ports[id], live)
    out.ports[id .. "/tcp"] = row
    if row.status ~= "inconclusive" then out.status = "compared" end
    if row.profile then
      local count = live and "observed_ports" or "changed_ports"
      out[count] = out[count] + 1
    end
  end
  return out
end

local function offline_report()
  local scans = {}
  for _, phase in ipairs(phases) do
    local ok, scan = pcall(measure, argument(phase))
    local reason
    if not ok then reason = ("%s: %s"):format(phase, scan)
    elseif scans.normal and scans.normal.address ~= scan.address then
      reason = "the loopback address differs between scans"
    elseif scans.normal and (scans.normal.version ~= scan.version or scans.normal.intensity ~= scan.intensity) then
      reason = "the recorded Nmap version or version intensity differs between scans"
    end
    if reason then
      local out = result(false)
      out.reason = reason
      return out
    end
    scans[phase] = scan
  end
  return report(scans.normal, scans.active, scans.restored)
end

-- All NSE threads for this invocation use the same baseline, including
-- prerule diagnostics and the hostrule check against Nmap's numeric address.
local function baseline()
  if not nmap.registry[SCRIPT_NAME] then
    local ok, scan
    if argument("live") ~= "1" or argument("active") or argument("restored") then
      ok, scan = false, "live comparison requires live=1 and only the normal XML file"
    else
      ok, scan = pcall(measure, argument("normal"))
    end
    nmap.registry[SCRIPT_NAME] = {ok=ok, value=scan}
  end
  return nmap.registry[SCRIPT_NAME]
end

prerule = function()
  if argument("live") then return not baseline().ok end
  return argument("normal") or argument("active") or argument("restored")
end

hostrule = function(host)
  if not argument("live") then return false end
  local saved = baseline()
  return saved.ok and saved.value.address == host.ip
end

action = function(host)
  if not argument("live") then
    if not host and prerule() then return offline_report() end
    return
  end
  local saved = baseline()
  if not host then
    if not saved.ok then
      local out = result(true)
      out.reason = saved.value
      return out
    end
    return
  end
  -- Forced NSE selection can bypass hostrule. Enforce the same scope here.
  if not saved.ok or saved.value.address ~= host.ip then return end
  local active = {ports={}}
  local port = nmap.get_ports(host, nil, "tcp", "open")
  while port do
    if saved.value.ports[port.number] then
      local v = port.version or {}
      active.ports[port.number] = {state=port.state, service={name=v.name, method=v.service_dtype,
        product=v.product, version=v.version, extrainfo=v.extrainfo}}
    end
    port = nmap.get_ports(host, port, "tcp", "open")
  end
  return report(saved.value, active)
end
