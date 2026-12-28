local http = require "http"
local json = require "json"
local shortport = require "shortport"
local stdnse = require "stdnse"
local string = require "string"
local table = require "table"
local url = require "url"

description = [[
Discovers Agent2Agent (A2A) protocol endpoints and parses their Agent Cards
across all known A2A specification versions (v0.1.0, v0.2.x, v0.3.0, and
v1.0.0+).

By default, the script queries <code>/.well-known/agent-card.json</code> (the
RFC 8615 standard path for A2A v0.3.0 and v1.0.0+) and falls back to
<code>/.well-known/agent.json</code> (the legacy path for A2A v0.1.0 and
v0.2.x). It displays both the agent's own version and the A2A protocol version,
along with supported interfaces/transports, capabilities, extensions, media
modalities, security schemes, JWS signature status, and skills.

When <code>http-agent-card.probe=true</code> is supplied, the script also
performs a safe, read-only protocol probe against the preferred HTTP interface
(<code>JSONRPC</code> or <code>HTTP+JSON</code>) using the method appropriate
for the detected A2A protocol version.
]]

---
-- @usage
-- nmap -p 80,443,8000,8080 --script http-agent-card <target>
-- nmap -sV -p 8000-8005 --script http-agent-card <target>
-- nmap -p 8000-8005 --script +http-agent-card --script-args http-agent-card.probe=true <target>
-- nmap -p 8000 --script http-agent-card --script-args http-agent-card.path=/.well-known/agent-card.json <target>
--
-- @output
-- PORT     STATE SERVICE
-- 8000/tcp open  http-alt
-- | http-agent-card:
-- |   Name: A2A Orchestrator
-- |   Agent Version: 2.0.0
-- |   Protocol Version: 1.0
-- |   Discovery Path: /.well-known/agent-card.json
-- |   Provider: Example Corp (https://example.com)
-- |   Description: Central orchestrator that coordinates workflows.
-- |   Interfaces:
-- |     https://agent.example.com/a2a (JSONRPC, v1.0)
-- |     https://agent.example.com/rest (HTTP+JSON, v1.0)
-- |   Capabilities: extendedAgentCard=true, pushNotifications=false, streaming=true
-- |   Input Modes: text/plain, application/json
-- |   Output Modes: text/plain, application/json
-- |   Security Schemes: bearerAuth (http/bearer)
-- |   Signed: Yes (1 JWS signature)
-- |   Skills:
-- |     AI Workflow Planning (workflow-planning): Use AI to plan and execute workflows [planning, orchestration]
-- |_  Endpoint Probe: Active (JSONRPC GetExtendedAgentCard, HTTP 200 at /a2a)
--
-- @xmloutput
-- <elem key="Name">A2A Orchestrator</elem>
-- <elem key="Agent Version">2.0.0</elem>
-- <elem key="Protocol Version">1.0</elem>
-- <elem key="Discovery Path">/.well-known/agent-card.json</elem>
-- <elem key="Provider">Example Corp (https://example.com)</elem>
-- <elem key="Description">Central orchestrator that coordinates workflows.</elem>
-- <table key="Interfaces">
-- <elem>https://agent.example.com/a2a (JSONRPC, v1.0)</elem>
-- <elem>https://agent.example.com/rest (HTTP+JSON, v1.0)</elem>
-- </table>
-- <elem key="Capabilities">extendedAgentCard=true, pushNotifications=false, streaming=true</elem>
-- <elem key="Input Modes">text/plain, application/json</elem>
-- <elem key="Output Modes">text/plain, application/json</elem>
-- <elem key="Security Schemes">bearerAuth (http/bearer)</elem>
-- <elem key="Signed">Yes (1 JWS signature)</elem>
-- <table key="Skills">
-- <elem>AI Workflow Planning (workflow-planning): Use AI to plan and execute workflows [planning, orchestration]</elem>
-- </table>
-- <elem key="Endpoint Probe">Active (JSONRPC GetExtendedAgentCard, HTTP 200 at /a2a)</elem>
--
-- @args http-agent-card.path Custom path for the Agent Card JSON. When unset,
--       probes <code>/.well-known/agent-card.json</code> then
--       <code>/.well-known/agent.json</code>.
-- @args http-agent-card.probe Boolean. Set to <code>true</code> to send a safe,
--       read-only probe to the preferred HTTP agent interface. Default:
--       <code>false</code>.

author = "OffSec OSAI Research"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.http

local DEFAULT_PATHS = {
  "/.well-known/agent-card.json", -- A2A v0.3.0 / v1.0.0+ (RFC 8615)
  "/.well-known/agent.json",      -- A2A v0.1.0 / v0.2.x (legacy)
}

local function is_present(val)
  return val ~= nil and val ~= json.NULL
end

local function is_object(val)
  return is_present(val) and json.typeof(val) == "object"
end

local function is_array(val)
  return is_present(val) and json.typeof(val) == "array"
end

local function non_empty_string(val)
  return type(val) == "string" and val ~= ""
end

local function get_field(tbl, camel, snake)
  if not is_object(tbl) then
    return nil
  end
  if is_present(tbl[camel]) then
    return tbl[camel]
  end
  if snake and is_present(tbl[snake]) then
    return tbl[snake]
  end
  return nil
end

local function parse_bool(val)
  if type(val) == "boolean" then
    return val
  elseif type(val) == "string" then
    local lower = val:lower()
    return lower == "true" or lower == "1" or lower == "yes"
  elseif type(val) == "number" then
    return val ~= 0
  end
  return false
end

local function is_valid_agent_card(card)
  if not is_object(card) then
    return false
  end
  local metadata = get_field(card, "metadata")
  local has_name = non_empty_string(card.name) or
    (is_object(metadata) and non_empty_string(metadata.id))
  if not has_name then
    return false
  end

  -- Require at least one A2A-specific structural field to avoid false positives.
  if is_array(get_field(card, "supportedInterfaces", "supported_interfaces")) or
     non_empty_string(get_field(card, "protocolVersion", "protocol_version")) or
     is_array(card.skills) or
     is_object(card.capabilities) or
     non_empty_string(card.serviceEndpoint) then
    return true
  end

  return false
end

local function collect_interfaces(card)
  local interfaces = {}
  local seen = {}

  local function add_interface(entry)
    if not non_empty_string(entry.url) then
      return
    end
    local binding = non_empty_string(entry.binding) and entry.binding or "JSONRPC"
    local pver = non_empty_string(entry.protocol_version) and entry.protocol_version or nil
    local tenant = non_empty_string(entry.tenant) and entry.tenant or nil
    local key = table.concat({
      entry.url,
      binding:upper(),
      pver or "",
      tenant or "",
    }, "|")
    if not seen[key] then
      seen[key] = true
      table.insert(interfaces, {
        url = entry.url,
        binding = binding,
        protocol_version = pver,
        tenant = tenant,
      })
    end
  end

  local top_proto_ver = get_field(card, "protocolVersion", "protocol_version")

  -- A2A v1.0.0+: supportedInterfaces (ordered; first entry is preferred)
  local supported = get_field(card, "supportedInterfaces", "supported_interfaces")
  if is_array(supported) then
    for _, iface in ipairs(supported) do
      if is_object(iface) then
        add_interface({
          url = iface.url,
          binding = get_field(iface, "protocolBinding", "protocol_binding") or iface.transport,
          protocol_version = get_field(iface, "protocolVersion", "protocol_version") or top_proto_ver,
          tenant = iface.tenant,
        })
      end
    end
  end

  -- A2A v0.1.0 - v0.3.0 (plus legacy serviceEndpoint): top-level serviceEndpoint or url
  local top_url = get_field(card, "serviceEndpoint", "service_endpoint") or get_field(card, "url")
  local pref_transport = get_field(card, "preferredTransport", "preferred_transport")
  if non_empty_string(top_url) then
    add_interface({
      url = top_url,
      binding = pref_transport or "JSONRPC",
      protocol_version = top_proto_ver,
    })
  end

  -- A2A v0.2.x - v0.3.0: additionalInterfaces
  local additional = get_field(card, "additionalInterfaces", "additional_interfaces")
  if is_array(additional) then
    for _, iface in ipairs(additional) do
      if is_object(iface) then
        add_interface({
          url = iface.url,
          binding = iface.transport or get_field(iface, "protocolBinding", "protocol_binding"),
          protocol_version = get_field(iface, "protocolVersion", "protocol_version") or top_proto_ver,
          tenant = iface.tenant,
        })
      end
    end
  end

  return interfaces
end

local function extract_major_minor(ver_str)
  if not non_empty_string(ver_str) then
    return nil
  end
  local major, minor = ver_str:match("^(%d+)%.(%d+)")
  if major and minor then
    return major .. "." .. minor
  end
  return nil
end

local function detect_protocol_versions(card, interfaces, discovered_path, headers)
  local versions = {}
  local seen = {}

  local function add_ver(v)
    if non_empty_string(v) and not seen[v] then
      seen[v] = true
      table.insert(versions, v)
    end
  end

  for _, iface in ipairs(interfaces) do
    add_ver(iface.protocol_version)
  end

  add_ver(get_field(card, "protocolVersion", "protocol_version"))

  if type(headers) == "table" and non_empty_string(headers["a2a-version"]) then
    add_ver(headers["a2a-version"])
  end

  local primary_version = versions[1]
  local display
  local family = "unknown"

  if #versions > 0 then
    display = table.concat(versions, ", ")
    local mm = extract_major_minor(primary_version)
    if mm then
      local maj, min = mm:match("^(%d+)%.(%d+)$")
      maj = tonumber(maj)
      min = tonumber(min)
      if maj and maj >= 1 then
        family = "1.0"
      elseif maj == 0 and min then
        if min >= 3 then
          family = "0.3"
        elseif min == 2 then
          family = "0.2"
        else
          family = "0.1"
        end
      end
    end
  else
    -- Infer protocol generation when no explicit protocolVersion is advertised.
    local caps = is_object(card.capabilities) and card.capabilities or {}
    if is_array(get_field(card, "supportedInterfaces", "supported_interfaces")) or
       is_present(get_field(caps, "extendedAgentCard", "extended_agent_card")) then
      display = "1.0 (inferred)"
      family = "1.0"
    elseif discovered_path == "/.well-known/agent-card.json" or is_array(card.signatures) then
      display = "0.3.x (inferred)"
      family = "0.3"
    elseif is_object(get_field(card, "securitySchemes", "security_schemes")) or
           is_array(get_field(card, "additionalInterfaces", "additional_interfaces")) or
           non_empty_string(get_field(card, "preferredTransport", "preferred_transport")) or
           is_present(get_field(card, "supportsAuthenticatedExtendedCard", "supports_authenticated_extended_card")) then
      display = "0.2.x (inferred)"
      family = "0.2"
    elseif is_object(card.authentication) or
           (discovered_path == "/.well-known/agent.json" and non_empty_string(card.url)) then
      display = "0.1.0 (inferred)"
      family = "0.1"
    else
      display = "Unknown"
      family = "unknown"
    end
  end

  return display, family, primary_version
end

local function format_interface(iface)
  local meta = {}
  if non_empty_string(iface.binding) then
    table.insert(meta, iface.binding)
  end
  if non_empty_string(iface.protocol_version) then
    table.insert(meta, "v" .. iface.protocol_version)
  end
  if non_empty_string(iface.tenant) then
    table.insert(meta, "tenant=" .. iface.tenant)
  end
  if #meta > 0 then
    return string.format("%s (%s)", iface.url, table.concat(meta, ", "))
  end
  return iface.url
end

local function format_security(card)
  local schemes_out = {}

  -- v1.0.0+ and v0.2.x/v0.3.0: securitySchemes
  local sec_schemes = get_field(card, "securitySchemes", "security_schemes")
  if is_object(sec_schemes) then
    local names = {}
    for name in pairs(sec_schemes) do
      table.insert(names, name)
    end
    table.sort(names)

    for _, name in ipairs(names) do
      local scheme = sec_schemes[name]
      if is_object(scheme) then
        local desc
        -- A2A v1.0.0 protobuf-union style security schemes
        local api_key = get_field(scheme, "apiKeySecurityScheme", "api_key_security_scheme")
        local http_auth = get_field(scheme, "httpAuthSecurityScheme", "http_auth_security_scheme")
        local oauth2 = get_field(scheme, "oauth2SecurityScheme", "oauth2_security_scheme")
        local oidc = get_field(scheme, "openIdConnectSecurityScheme", "open_id_connect_security_scheme")
        local mtls = get_field(scheme, "mtlsSecurityScheme", "mtls_security_scheme")

        if is_object(api_key) then
          local loc = get_field(api_key, "location") or api_key["in"]
          desc = non_empty_string(loc) and ("apiKey/" .. loc) or "apiKey"
        elseif is_object(http_auth) then
          desc = non_empty_string(http_auth.scheme) and ("http/" .. http_auth.scheme) or "http"
        elseif is_object(oauth2) then
          desc = "oauth2"
        elseif is_object(oidc) then
          desc = "openIdConnect"
        elseif is_object(mtls) then
          desc = "mutualTLS"
        elseif non_empty_string(scheme.type) then
          -- A2A v0.2.x / v0.3.0 OpenAPI 3.0 SecurityScheme style
          local detail = scheme.scheme or scheme["in"]
          if non_empty_string(detail) then
            desc = scheme.type .. "/" .. detail
          else
            desc = scheme.type
          end
        end

        if desc then
          table.insert(schemes_out, string.format("%s (%s)", name, desc))
        else
          table.insert(schemes_out, name)
        end
      end
    end
  end

  -- A2A v0.1.0: authentication.schemes
  if #schemes_out == 0 and is_object(card.authentication) and is_array(card.authentication.schemes) then
    for _, s in ipairs(card.authentication.schemes) do
      if non_empty_string(s) then
        table.insert(schemes_out, s)
      end
    end
  end

  if #schemes_out == 0 then
    return "None advertised"
  end
  return table.concat(schemes_out, ", ")
end

local function extract_base_path(endpoint_url)
  local parsed = url.parse(endpoint_url)
  if not parsed then
    return "/"
  end
  local path = parsed.path
  if not non_empty_string(path) then
    path = "/"
  end
  if non_empty_string(parsed.query) then
    path = path .. "?" .. parsed.query
  end
  return path
end

local function join_path(base, suffix)
  local clean_base = base:gsub("%?.*$", ""):gsub("/+$", "")
  if clean_base == "" then
    return suffix
  end
  return clean_base .. suffix
end

local function probe_interface(host, port, iface, version_family, proto_version, supports_extended)
  local binding = (iface.binding or "JSONRPC"):upper()
  if binding == "GRPC" then
    return "Skipped (GRPC binding; HTTP probe not applicable)"
  end

  local base_path = extract_base_path(iface.url)
  local header_ver = extract_major_minor(iface.protocol_version or proto_version)
  local headers = {}
  if header_ver then
    headers["A2A-Version"] = header_ver
  end

  -- HTTP+JSON / REST binding
  if binding == "HTTP+JSON" or binding == "HTTP" or binding == "REST" then
    headers["Accept"] = "application/a2a+json, application/json"
    local target_path
    if version_family == "1.0" then
      target_path = join_path(base_path, supports_extended and "/extendedAgentCard" or "/tasks")
    else
      target_path = join_path(base_path, supports_extended and "/v1/card" or "/v1/tasks/00000000-0000-0000-0000-000000000000")
    end

    local res = http.get(host, port, target_path, { header = headers })
    if not (res and res.status) then
      return "Unresponsive / Filtered"
    end
    local resp_ver = type(res.header) == "table" and res.header["a2a-version"] or nil
    if res.status == 200 then
      return string.format("Active (HTTP+JSON, HTTP 200 at %s)", target_path), resp_ver
    elseif res.status == 401 or res.status == 403 then
      return string.format("Active - Authentication Required (HTTP+JSON, HTTP %d at %s)", res.status, target_path), resp_ver
    elseif res.status == 400 or res.status == 404 or res.status == 405 then
      local ok, body = json.parse(res.body or "")
      if ok and is_object(body) then
        return string.format("Active (HTTP+JSON, HTTP %d at %s)", res.status, target_path), resp_ver
      end
      return string.format("Responding (HTTP+JSON, HTTP %d at %s)", res.status, target_path), resp_ver
    else
      return string.format("Unexpected HTTP %d at %s", res.status, target_path), resp_ver
    end
  end

  -- JSON-RPC 2.0 binding (default across v0.1.0, v0.2.x, v0.3.0, and v1.0.0+)
  local method
  local params
  if version_family == "1.0" then
    if supports_extended then
      method = "GetExtendedAgentCard"
    else
      method = "ListTasks"
    end
    params = json.make_object({})
  elseif version_family == "0.3" and supports_extended then
    method = "agent/getAuthenticatedExtendedCard"
    params = json.make_object({})
  else
    method = "tasks/get"
    params = { id = "00000000-0000-0000-0000-000000000000" }
  end

  headers["Content-Type"] = "application/json"
  local payload = json.generate({
    jsonrpc = "2.0",
    id = 1,
    method = method,
    params = params,
  })

  local res = http.post(host, port, base_path, { header = headers }, nil, payload)
  if not (res and res.status) then
    return "Unresponsive / Filtered"
  end

  local resp_ver = type(res.header) == "table" and res.header["a2a-version"] or nil
  if res.status == 401 or res.status == 403 then
    return string.format("Active - Authentication Required (JSONRPC %s, HTTP %d at %s)", method, res.status, base_path), resp_ver
  end

  local ok, body = json.parse(res.body or "")
  if ok and is_object(body) and body.jsonrpc == "2.0" then
    if is_present(body.result) then
      return string.format("Active (JSONRPC %s, HTTP %d at %s)", method, res.status, base_path), resp_ver
    elseif is_object(body.error) then
      local code = is_present(body.error.code) and tostring(body.error.code) or "?"
      local msg = non_empty_string(body.error.message) and body.error.message or "error"
      return string.format("Active (JSONRPC %s, HTTP %d, RPC error %s: %s at %s)", method, res.status, code, msg, base_path), resp_ver
    end
  end

  if res.status == 200 or res.status == 400 or res.status == 405 then
    return string.format("Responding (HTTP %d at %s, non-JSON-RPC response)", res.status, base_path), resp_ver
  end

  return string.format("Unresponsive / Filtered (HTTP %d at %s)", res.status, base_path), resp_ver
end

local function fetch_agent_card(host, port, custom_path)
  local paths = non_empty_string(custom_path) and { custom_path } or DEFAULT_PATHS
  for _, path in ipairs(paths) do
    local response = http.get(host, port, path)
    if response and response.status == 200 and non_empty_string(response.body) then
      local ok, card = json.parse(response.body)
      if ok and is_valid_agent_card(card) then
        return card, path, response.header
      end
    end
  end
  return nil
end

action = function(host, port)
  local custom_path = stdnse.get_script_args(SCRIPT_NAME .. ".path")
  local do_probe = parse_bool(stdnse.get_script_args(SCRIPT_NAME .. ".probe"))

  local card, discovered_path, response_headers = fetch_agent_card(host, port, custom_path)
  if not card then
    return nil
  end

  local interfaces = collect_interfaces(card)
  local proto_ver_display, version_family, primary_proto_ver =
    detect_protocol_versions(card, interfaces, discovered_path, response_headers)

  local metadata = is_object(card.metadata) and card.metadata or {}
  local provider = is_object(card.provider) and card.provider or {}

  local output = stdnse.output_table()

  output["Name"] = non_empty_string(card.name) and card.name
    or (non_empty_string(metadata.id) and metadata.id)
    or "Unknown"

  local agent_ver = get_field(card, "version") or get_field(metadata, "version")
  output["Agent Version"] = non_empty_string(agent_ver) and agent_ver or "N/A"
  output["Protocol Version"] = proto_ver_display
  output["Discovery Path"] = discovered_path

  if non_empty_string(provider.organization) then
    if non_empty_string(provider.url) then
      output["Provider"] = string.format("%s (%s)", provider.organization, provider.url)
    else
      output["Provider"] = provider.organization
    end
  elseif non_empty_string(metadata.author) or non_empty_string(card.author) then
    output["Author"] = metadata.author or card.author
  end

  if non_empty_string(metadata.model) then
    output["Model"] = metadata.model
  end

  if non_empty_string(card.description) then
    output["Description"] = card.description
  end

  local doc_url = get_field(card, "documentationUrl", "documentation_url")
  if non_empty_string(doc_url) then
    output["Documentation"] = doc_url
  end

  if #interfaces > 0 then
    local iface_out = {}
    for _, iface in ipairs(interfaces) do
      table.insert(iface_out, format_interface(iface))
    end
    output["Interfaces"] = iface_out
  end

  -- Capabilities and extensions
  local caps_out = {}
  local extensions_out = {}
  local supports_extended = false

  if is_object(card.capabilities) then
    for k, v in pairs(card.capabilities) do
      if (k == "extensions") and is_array(v) then
        for _, ext in ipairs(v) do
          if is_object(ext) and non_empty_string(ext.uri) then
            local line = ext.uri
            if ext.required == true then
              line = line .. " (required)"
            end
            if non_empty_string(ext.description) then
              line = line .. ": " .. ext.description
            end
            table.insert(extensions_out, line)
          end
        end
      elseif is_present(v) and type(v) ~= "table" then
        if (k == "extendedAgentCard" or k == "extended_agent_card") and v == true then
          supports_extended = true
        end
        table.insert(caps_out, k .. "=" .. tostring(v))
      end
    end
  end

  local legacy_ext = get_field(card, "supportsAuthenticatedExtendedCard", "supports_authenticated_extended_card")
  if type(legacy_ext) == "boolean" then
    if legacy_ext then
      supports_extended = true
    end
    table.insert(caps_out, "supportsAuthenticatedExtendedCard=" .. tostring(legacy_ext))
  end

  if #caps_out > 0 then
    table.sort(caps_out)
    output["Capabilities"] = table.concat(caps_out, ", ")
  end

  if #extensions_out > 0 then
    output["Extensions"] = extensions_out
  end

  local input_modes = get_field(card, "defaultInputModes", "default_input_modes")
  if is_array(input_modes) and #input_modes > 0 then
    local modes = {}
    for _, m in ipairs(input_modes) do
      if non_empty_string(m) then table.insert(modes, m) end
    end
    if #modes > 0 then
      output["Input Modes"] = table.concat(modes, ", ")
    end
  end

  local output_modes = get_field(card, "defaultOutputModes", "default_output_modes")
  if is_array(output_modes) and #output_modes > 0 then
    local modes = {}
    for _, m in ipairs(output_modes) do
      if non_empty_string(m) then table.insert(modes, m) end
    end
    if #modes > 0 then
      output["Output Modes"] = table.concat(modes, ", ")
    end
  end

  output["Security Schemes"] = format_security(card)

  if is_array(card.signatures) and #card.signatures > 0 then
    local n = #card.signatures
    output["Signed"] = string.format("Yes (%d JWS %s)", n, n == 1 and "signature" or "signatures")
  end

  if is_array(card.skills) and #card.skills > 0 then
    local skills_out = {}
    for _, skill in ipairs(card.skills) do
      if is_object(skill) then
        local s_name = non_empty_string(skill.name) and skill.name
          or (non_empty_string(skill.id) and skill.id)
          or "Skill"
        local s_id = skill.id
        local s_desc = skill.description
        local line = s_name
        if non_empty_string(s_id) and s_name ~= s_id then
          line = line .. " (" .. s_id .. ")"
        end
        if non_empty_string(s_desc) then
          line = line .. ": " .. s_desc
        end
        if is_array(skill.tags) and #skill.tags > 0 then
          local tags = {}
          for _, t in ipairs(skill.tags) do
            if non_empty_string(t) then table.insert(tags, t) end
          end
          if #tags > 0 then
            line = line .. " [" .. table.concat(tags, ", ") .. "]"
          end
        end
        table.insert(skills_out, line)
      end
    end
    if #skills_out > 0 then
      output["Skills"] = skills_out
    end
  end

  -- Optional read-only probe of the preferred HTTP interface
  if do_probe and #interfaces > 0 then
    local target_iface = interfaces[1]
    -- Prefer the first non-GRPC interface if the primary is GRPC
    for _, iface in ipairs(interfaces) do
      if (iface.binding or "JSONRPC"):upper() ~= "GRPC" then
        target_iface = iface
        break
      end
    end
    local probe_result, probe_header_ver = probe_interface(
      host, port, target_iface, version_family, primary_proto_ver, supports_extended
    )
    if non_empty_string(probe_header_ver) and not primary_proto_ver then
      output["Protocol Version"] = probe_header_ver .. " (from probe header)"
    end
    output["Endpoint Probe"] = probe_result
  end

  return output
end
