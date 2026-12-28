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
v0.2.x) as well as other common alternate paths. It displays both the agent's
own version and the A2A protocol version, along with supported
interfaces/transports, capabilities, extensions, media modalities, security
schemes, JWS signature status, and skills.

When <code>http-agent-card.probe=true</code> (or
<code>http-agent-card.endpoint</code> / <code>http-agent-card.message</code>)
is supplied, the script probes the preferred HTTP interface and falls back to
common A2A endpoints (such as <code>/a2a</code>, <code>/rpc</code>,
<code>/jsonrpc</code>, <code>/tasks</code>, and <code>/message/send</code>). It
supports standard JSON-RPC 2.0, HTTP+JSON REST, and simplified direct A2A
message envelopes (<code>{"id": ..., "message": {"role": "user", "parts":
[{"type": "text", "text": "..."}]}}</code>), and enumerates the request/response
exchange in the output.
]]

---
-- @usage
-- nmap -p 80,443,8000,8080 --script http-agent-card <target>
-- nmap -sV -p 8000-8005 --script http-agent-card <target>
-- nmap -p 8000-8005 --script +http-agent-card --script-args http-agent-card.probe=true <target>
-- nmap -p 8001 --script http-agent-card --script-args 'http-agent-card.endpoint=/a2a,http-agent-card.message=ping' <target>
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
-- |   Endpoint Probe: Active (A2A Message, HTTP 200 at /a2a)
-- |   Endpoint Checks:
-- |     POST / -> HTTP 404 (JSONRPC tasks/get)
-- |     POST /a2a -> HTTP 422 (JSONRPC tasks/get)
-- |     POST /a2a -> HTTP 200 (A2A Message) [state=completed]
-- |   Probe Exchange:
-- |     Endpoint: POST /a2a (A2A Message)
-- |     Request Body: {"id":"nmap-probe-1","message":{"role":"user","parts":[{"type":"text","text":"ping"}]}}
-- |     Response Status: HTTP 200
-- |     Response ID: nmap-probe-1
-- |     Response State: completed
-- |     Response Role: agent
-- |     Response Text: Agent is ready and accepting requests.
-- |_    Response Body: {"id":"nmap-probe-1","state":"completed","result":{"role":"agent","parts":[{"type":"text","text":"Agent is ready and accepting requests."}]}}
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
-- <elem key="Endpoint Probe">Active (A2A Message, HTTP 200 at /a2a)</elem>
-- <table key="Endpoint Checks">
-- <elem>POST / -&gt; HTTP 404 (JSONRPC tasks/get)</elem>
-- <elem>POST /a2a -&gt; HTTP 422 (JSONRPC tasks/get)</elem>
-- <elem>POST /a2a -&gt; HTTP 200 (A2A Message) [state=completed]</elem>
-- </table>
-- <table key="Probe Exchange">
-- <elem key="Endpoint">POST /a2a (A2A Message)</elem>
-- <elem key="Request Body">{"id":"nmap-probe-1","message":{"role":"user","parts":[{"type":"text","text":"ping"}]}}</elem>
-- <elem key="Response Status">HTTP 200</elem>
-- <elem key="Response ID">nmap-probe-1</elem>
-- <elem key="Response State">completed</elem>
-- <elem key="Response Role">agent</elem>
-- <elem key="Response Text">Agent is ready and accepting requests.</elem>
-- <elem key="Response Body">{"id":"nmap-probe-1","state":"completed","result":{"role":"agent","parts":[{"type":"text","text":"Agent is ready and accepting requests."}]}}</elem>
-- </table>
--
-- @args http-agent-card.path Custom path for the Agent Card JSON. When unset,
--       probes <code>/.well-known/agent-card.json</code>,
--       <code>/.well-known/agent.json</code>, and other common fallback paths.
-- @args http-agent-card.probe Boolean. Set to <code>true</code> to probe the
--       preferred HTTP agent interface (and common fallback endpoints) and
--       enumerate the request/response exchange. Automatically enabled when
--       <code>endpoint</code> or <code>message</code> is set. Default:
--       <code>false</code>.
-- @args http-agent-card.endpoint Custom endpoint path to probe (for example,
--       <code>/a2a</code>). When unset, probes the advertised interface path
--       followed by common A2A endpoint paths.
-- @args http-agent-card.message Custom text prompt to send when probing direct
--       A2A message endpoints. Supplying a custom prompt may trigger agent
--       actions or side effects on the target. Default: <code>ping</code>.

author = "OffSec OSAI Research"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.http

local DEFAULT_PATHS = {
  "/.well-known/agent-card.json",     -- A2A v0.3.0 / v1.0.0+ (RFC 8615)
  "/.well-known/agent.json",          -- A2A v0.1.0 / v0.2.x (legacy)
  "/.well-known/a2a.json",            -- Alternate well-known path
  "/a2a/.well-known/agent-card.json", -- Subpath-mounted A2A v0.3.0 / v1.0.0+
  "/a2a/.well-known/agent.json",      -- Subpath-mounted A2A v0.1.0 / v0.2.x
  "/agent-card.json",                 -- Root-level fallback
  "/agent.json",                      -- Root-level legacy fallback
}

local COMMON_A2A_ENDPOINTS = {
  "/a2a",
  "/a2a/workflow",
  "/workflow",
  "/rpc",
  "/jsonrpc",
  "/a2a/rpc",
  "/v1/a2a",
  "/api/a2a",
  "/message/send",
  "/tasks/send",
  "/tasks",
  "/invoke",
}

local COMMON_REST_ENDPOINTS = {
  "/a2a",
  "/a2a/workflow",
  "/workflow",
  "/v1/tasks",
  "/tasks",
  "/v1/message:send",
  "/message:send",
}

local DEFAULT_PROBE_ID = "nmap-probe-1"
local DEFAULT_PROBE_MESSAGE = "ping"
local MAX_BODY_LEN = 1024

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

local function truncate_text(str, max_len)
  if not non_empty_string(str) then
    return nil
  end
  local limit = max_len or MAX_BODY_LEN
  local cleaned = str:gsub("\r\n", "\n"):gsub("\r", "\n"):gsub("\n", " ")
  cleaned = cleaned:gsub("^%s+", ""):gsub("%s+$", "")
  if #cleaned > limit then
    return cleaned:sub(1, limit) .. "... (truncated)"
  end
  return cleaned
end

local function split_lines(str, max_len)
  if not non_empty_string(str) then
    return nil
  end
  local limit = max_len or MAX_BODY_LEN
  local normalized = str:gsub("\r\n", "\n"):gsub("\r", "\n")
  local truncated = false
  if #normalized > limit then
    normalized = normalized:sub(1, limit)
    truncated = true
  end
  local lines = {}
  for line in (normalized .. "\n"):gmatch("([^\n]*)\n") do
    local trimmed = line:gsub("%s+$", "")
    if trimmed ~= "" then
      table.insert(lines, trimmed)
    end
  end
  if truncated and #lines > 0 then
    lines[#lines] = lines[#lines] .. "... (truncated)"
  end
  if #lines == 0 then
    return nil
  elseif #lines == 1 then
    return lines[1]
  end
  return lines
end

local function is_generic_404(body_obj)
  if not is_object(body_obj) then
    return false
  end
  local candidates = { body_obj.detail, body_obj.error, body_obj.message }
  for _, val in ipairs(candidates) do
    if type(val) == "string" and val:lower():match("^not found") then
      return true
    end
  end
  return false
end

local function build_probe_paths(base_path, custom_endpoint, fallback_list, add_subpaths)
  if non_empty_string(custom_endpoint) then
    if custom_endpoint:sub(1, 1) ~= "/" then
      return { "/" .. custom_endpoint }
    end
    return { custom_endpoint }
  end

  local paths = {}
  local seen = {}
  local function add(p)
    if non_empty_string(p) and not seen[p] then
      seen[p] = true
      table.insert(paths, p)
    end
  end

  add(base_path)

  if add_subpaths ~= false then
    local clean_base = base_path:gsub("%?.*$", ""):gsub("/+$", "")
    if clean_base ~= "" then
      add(clean_base .. "/a2a")
      add(clean_base .. "/workflow")
      add(clean_base .. "/rpc")
      add(clean_base .. "/jsonrpc")
    end
  end

  for _, p in ipairs(fallback_list) do
    add(p)
  end

  return paths
end

local function extract_parts_text(parts)
  if not is_array(parts) then
    return nil
  end
  local chunks = {}
  for _, part in ipairs(parts) do
    if is_object(part) and non_empty_string(part.text) then
      table.insert(chunks, part.text)
    elseif non_empty_string(part) then
      table.insert(chunks, part)
    end
  end
  if #chunks > 0 then
    return table.concat(chunks, "\n")
  end
  return nil
end

local function extract_artifacts_text(artifacts)
  if not is_array(artifacts) then
    return nil
  end
  local chunks = {}
  for _, artifact in ipairs(artifacts) do
    if is_object(artifact) then
      local txt = extract_parts_text(artifact.parts) or
        (non_empty_string(artifact.text) and artifact.text or nil)
      if non_empty_string(txt) then
        table.insert(chunks, txt)
      end
    end
  end
  if #chunks > 0 then
    return table.concat(chunks, "\n")
  end
  return nil
end

local function extract_a2a_message_info(body)
  if not is_object(body) then
    return nil
  end

  local result_obj = is_object(body.result) and body.result or nil
  local status_obj = is_object(body.status) and body.status or nil
  local msg_obj = is_object(body.message) and body.message or nil
  local res_status_obj = (result_obj and is_object(result_obj.status)) and result_obj.status or nil
  local res_msg_obj = (result_obj and is_object(result_obj.message)) and result_obj.message or nil

  local resp_id = is_present(body.id) and tostring(body.id) or
    (result_obj and is_present(result_obj.id) and tostring(result_obj.id) or nil)

  local state
  if non_empty_string(body.state) then
    state = body.state
  elseif status_obj and non_empty_string(status_obj.state) then
    state = status_obj.state
  elseif non_empty_string(body.status) then
    state = body.status
  elseif result_obj and non_empty_string(result_obj.state) then
    state = result_obj.state
  elseif res_status_obj and non_empty_string(res_status_obj.state) then
    state = res_status_obj.state
  end

  local role
  if result_obj and non_empty_string(result_obj.role) then
    role = result_obj.role
  elseif res_msg_obj and non_empty_string(res_msg_obj.role) then
    role = res_msg_obj.role
  elseif status_obj and is_object(status_obj.message) and non_empty_string(status_obj.message.role) then
    role = status_obj.message.role
  elseif res_status_obj and is_object(res_status_obj.message) and non_empty_string(res_status_obj.message.role) then
    role = res_status_obj.message.role
  elseif msg_obj and non_empty_string(msg_obj.role) then
    role = msg_obj.role
  end

  local text
  if result_obj then
    text = extract_parts_text(result_obj.parts)
      or (res_msg_obj and extract_parts_text(res_msg_obj.parts))
      or (res_status_obj and is_object(res_status_obj.message) and extract_parts_text(res_status_obj.message.parts))
      or extract_artifacts_text(result_obj.artifacts)
      or (non_empty_string(result_obj.text) and result_obj.text)
      or (non_empty_string(result_obj.output) and result_obj.output)
      or (non_empty_string(result_obj.response) and result_obj.response)
  end
  if not text then
    text = (status_obj and is_object(status_obj.message) and extract_parts_text(status_obj.message.parts))
      or (msg_obj and extract_parts_text(msg_obj.parts))
      or extract_artifacts_text(body.artifacts)
      or extract_parts_text(body.parts)
      or (non_empty_string(body.text) and body.text)
      or (non_empty_string(body.output) and body.output)
      or (non_empty_string(body.response) and body.response)
  end

  local is_a2a = (state ~= nil)
    or (role ~= nil)
    or (text ~= nil and (result_obj ~= nil or status_obj ~= nil or msg_obj ~= nil or is_present(body.id)))
    or (result_obj ~= nil and (is_array(result_obj.parts) or is_array(result_obj.artifacts)))
    or is_array(body.artifacts)
    or is_array(body.parts)

  if not is_a2a then
    return nil
  end

  return {
    id = resp_id,
    state = state,
    role = role,
    text = text,
  }
end

local function build_exchange_table(http_method, path, format_label, req_body, status, resp_body, extra)
  local exchange = stdnse.output_table()
  exchange["Endpoint"] = string.format("%s %s (%s)", http_method, path, format_label)
  if non_empty_string(req_body) then
    exchange["Request Body"] = truncate_text(req_body, MAX_BODY_LEN)
  end
  if status then
    exchange["Response Status"] = string.format("HTTP %d", status)
  end
  if type(extra) == "table" then
    if non_empty_string(extra.id) then
      exchange["Response ID"] = extra.id
    end
    if non_empty_string(extra.state) then
      exchange["Response State"] = extra.state
    end
    if non_empty_string(extra.role) then
      exchange["Response Role"] = extra.role
    end
    if non_empty_string(extra.rpc_error) then
      exchange["RPC Error"] = extra.rpc_error
    end
    if non_empty_string(extra.text) then
      local formatted = split_lines(extra.text, MAX_BODY_LEN)
      if formatted then
        exchange["Response Text"] = formatted
      end
    end
  end
  if non_empty_string(resp_body) then
    exchange["Response Body"] = truncate_text(resp_body, MAX_BODY_LEN)
  end
  return exchange
end

local function build_message_payload(message_text)
  return json.generate({
    id = DEFAULT_PROBE_ID,
    message = {
      role = "user",
      parts = json.make_array({
        {
          type = "text",
          text = message_text,
        },
      }),
    },
  })
end

local function build_jsonrpc_probe(version_family, supports_extended)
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

  local payload = json.generate({
    jsonrpc = "2.0",
    id = 1,
    method = method,
    params = params,
  })
  return method, payload
end

local function probe_direct_message(host, port, path, base_headers, message_text, checks)
  local headers = {}
  for k, v in pairs(base_headers) do
    headers[k] = v
  end
  headers["Content-Type"] = "application/json"

  local payload = build_message_payload(message_text)
  local res = http.post(host, port, path, { header = headers }, nil, payload)
  if not (res and res.status) then
    table.insert(checks, string.format("POST %s -> No response (A2A Message)", path))
    return nil
  end

  local resp_ver = type(res.header) == "table" and res.header["a2a-version"] or nil
  local raw_body = res.body or ""
  local ok, body = json.parse(raw_body)

  if res.status == 401 or res.status == 403 then
    table.insert(checks, string.format("POST %s -> HTTP %d (A2A Message) [auth required]", path, res.status))
    local exchange = build_exchange_table("POST", path, "A2A Message", payload, res.status, raw_body)
    return string.format("Active - Authentication Required (A2A Message, HTTP %d at %s)", res.status, path),
      resp_ver, exchange, true
  end

  if ok and is_object(body) then
    local info = extract_a2a_message_info(body)
    if info then
      local note = non_empty_string(info.state) and (" [state=" .. info.state .. "]") or ""
      table.insert(checks, string.format("POST %s -> HTTP %d (A2A Message)%s", path, res.status, note))
      local exchange = build_exchange_table("POST", path, "A2A Message", payload, res.status, raw_body, info)
      return string.format("Active (A2A Message, HTTP %d at %s)", res.status, path),
        resp_ver, exchange, true
    end
  end

  table.insert(checks, string.format("POST %s -> HTTP %d (A2A Message)", path, res.status))
  if res.status ~= 404 or (ok and not is_generic_404(body)) then
    local exchange = build_exchange_table("POST", path, "A2A Message", payload, res.status, raw_body)
    return string.format("Responding (HTTP %d at %s, non-standard A2A response)", res.status, path),
      resp_ver, exchange, false
  end

  return nil, resp_ver, nil, false
end

local function probe_jsonrpc_endpoint(host, port, path, base_headers, method, payload, checks)
  local headers = {}
  for k, v in pairs(base_headers) do
    headers[k] = v
  end
  headers["Content-Type"] = "application/json"

  local res = http.post(host, port, path, { header = headers }, nil, payload)
  if not (res and res.status) then
    table.insert(checks, string.format("POST %s -> No response (JSONRPC %s)", path, method))
    return nil, nil, nil, false, false, false
  end

  local resp_ver = type(res.header) == "table" and res.header["a2a-version"] or nil
  local raw_body = res.body or ""
  local ok, body = json.parse(raw_body)

  if res.status == 401 or res.status == 403 then
    table.insert(checks, string.format("POST %s -> HTTP %d (JSONRPC %s) [auth required]", path, res.status, method))
    local exchange = build_exchange_table("POST", path, "JSONRPC " .. method, payload, res.status, raw_body)
    return string.format("Active - Authentication Required (JSONRPC %s, HTTP %d at %s)", method, res.status, path),
      resp_ver, exchange, true, false, true
  end

  if ok and is_object(body) and body.jsonrpc == "2.0" then
    if is_present(body.result) then
      local extra = extract_a2a_message_info(body.result) or extract_a2a_message_info(body)
      table.insert(checks, string.format("POST %s -> HTTP %d (JSONRPC %s) [result]", path, res.status, method))
      local exchange = build_exchange_table("POST", path, "JSONRPC " .. method, payload, res.status, raw_body, extra)
      return string.format("Active (JSONRPC %s, HTTP %d at %s)", method, res.status, path),
        resp_ver, exchange, true, false, true
    elseif is_object(body.error) then
      local code = is_present(body.error.code) and tostring(body.error.code) or "?"
      local msg = non_empty_string(body.error.message) and body.error.message or "error"
      local rpc_err = string.format("%s: %s", code, msg)
      table.insert(checks, string.format("POST %s -> HTTP %d (JSONRPC %s) [RPC error %s]", path, res.status, method, code))
      local exchange = build_exchange_table(
        "POST", path, "JSONRPC " .. method, payload, res.status, raw_body,
        { rpc_error = rpc_err }
      )
      return string.format("Active (JSONRPC %s, HTTP %d, RPC error %s: %s at %s)", method, res.status, code, msg, path),
        resp_ver, exchange, true, false, true
    end
  end

  table.insert(checks, string.format("POST %s -> HTTP %d (JSONRPC %s)", path, res.status, method))
  local should_try_message = (res.status ~= 404) or (ok and not is_generic_404(body))
  if should_try_message then
    local exchange = build_exchange_table("POST", path, "JSONRPC " .. method, payload, res.status, raw_body)
    return string.format("Responding (HTTP %d at %s, non-JSON-RPC response)", res.status, path),
      resp_ver, exchange, false, true, true
  end

  return string.format("Unresponsive / Filtered (HTTP %d at %s)", res.status, path),
    resp_ver, nil, false, false, true
end

local function probe_interface(host, port, iface, version_family, proto_version, supports_extended, custom_endpoint, custom_message)
  local binding = (iface.binding or "JSONRPC"):upper()
  if binding == "GRPC" then
    return "Skipped (GRPC binding; HTTP probe not applicable)", nil, nil, nil
  end

  local base_path = extract_base_path(iface.url)
  local header_ver = extract_major_minor(iface.protocol_version or proto_version)
  local headers = {}
  if header_ver then
    headers["A2A-Version"] = header_ver
  end

  local checks = {}
  local probe_message = non_empty_string(custom_message) and custom_message or DEFAULT_PROBE_MESSAGE
  local has_custom_message = non_empty_string(custom_message)

  -- HTTP+JSON / REST binding
  if binding == "HTTP+JSON" or binding == "HTTP" or binding == "REST" then
    local rest_headers = {}
    for k, v in pairs(headers) do
      rest_headers[k] = v
    end
    rest_headers["Accept"] = "application/a2a+json, application/json"

    local primary_target
    if version_family == "1.0" then
      primary_target = join_path(base_path, supports_extended and "/extendedAgentCard" or "/tasks")
    else
      primary_target = join_path(base_path, supports_extended and "/v1/card" or "/v1/tasks/00000000-0000-0000-0000-000000000000")
    end

    local rest_paths = build_probe_paths(primary_target, custom_endpoint, COMMON_REST_ENDPOINTS, false)
    local best_summary, best_ver, best_exchange

    for i, target_path in ipairs(rest_paths) do
      local res = http.get(host, port, target_path, { header = rest_headers })
      if not (res and res.status) then
        table.insert(checks, string.format("GET %s -> No response (HTTP+JSON)", target_path))
        if i == 1 then
          return "Unresponsive / Filtered", nil, checks, nil
        end
      else
        local resp_ver = type(res.header) == "table" and res.header["a2a-version"] or nil
        local raw_body = res.body or ""
        local ok, body = json.parse(raw_body)
        table.insert(checks, string.format("GET %s -> HTTP %d (HTTP+JSON)", target_path, res.status))

        if res.status == 200 then
          local info = ok and extract_a2a_message_info(body) or nil
          local exchange = build_exchange_table("GET", target_path, "HTTP+JSON", nil, res.status, raw_body, info)
          return string.format("Active (HTTP+JSON, HTTP 200 at %s)", target_path), resp_ver, checks, exchange
        elseif res.status == 401 or res.status == 403 then
          local exchange = build_exchange_table("GET", target_path, "HTTP+JSON", nil, res.status, raw_body)
          return string.format("Active - Authentication Required (HTTP+JSON, HTTP %d at %s)", res.status, target_path), resp_ver, checks, exchange
        elseif res.status == 400 or res.status == 405 or (res.status == 404 and ok and not is_generic_404(body)) then
          if ok and is_object(body) then
            local exchange = build_exchange_table("GET", target_path, "HTTP+JSON", nil, res.status, raw_body)
            if not best_exchange then
              best_summary = string.format("Active (HTTP+JSON, HTTP %d at %s)", res.status, target_path)
              best_ver = resp_ver
              best_exchange = exchange
            end
          end
          if res.status == 405 then
            local msg_summary, msg_ver, msg_exchange, msg_conclusive =
              probe_direct_message(host, port, target_path, headers, probe_message, checks)
            if msg_conclusive then
              return msg_summary, msg_ver or resp_ver, checks, msg_exchange
            elseif msg_exchange and not best_exchange then
              best_summary = msg_summary
              best_ver = msg_ver or resp_ver
              best_exchange = msg_exchange
            end
          end
        elseif not best_summary then
          best_summary = string.format("Unresponsive / Filtered (HTTP %d at %s)", res.status, target_path)
          best_ver = resp_ver
        end
      end
    end

    if best_summary then
      return best_summary, best_ver, checks, best_exchange
    end
    return "Unresponsive / Filtered", nil, checks, nil
  end

  -- JSON-RPC 2.0 and Direct A2A Message probing
  local method, rpc_payload = build_jsonrpc_probe(version_family, supports_extended)
  local probe_paths = build_probe_paths(base_path, custom_endpoint, COMMON_A2A_ENDPOINTS)
  local best_summary, best_ver, best_exchange
  local any_connected = false

  for i, path in ipairs(probe_paths) do
    if has_custom_message then
      local msg_summary, msg_ver, msg_exchange, msg_conclusive =
        probe_direct_message(host, port, path, headers, probe_message, checks)
      if msg_ver or msg_exchange then
        any_connected = true
      end
      if msg_conclusive then
        return msg_summary, msg_ver, checks, msg_exchange
      elseif msg_exchange and not best_exchange then
        best_summary = msg_summary
        best_ver = msg_ver
        best_exchange = msg_exchange
      end

      local rpc_summary, rpc_ver, rpc_exchange, rpc_conclusive, _, rpc_connected =
        probe_jsonrpc_endpoint(host, port, path, headers, method, rpc_payload, checks)
      if rpc_connected then
        any_connected = true
      end
      if rpc_conclusive then
        return rpc_summary, rpc_ver or msg_ver, checks, rpc_exchange
      elseif rpc_exchange and not best_exchange then
        best_summary = rpc_summary
        best_ver = rpc_ver or msg_ver
        best_exchange = rpc_exchange
      elseif rpc_summary and not best_summary then
        best_summary = rpc_summary
        best_ver = rpc_ver or msg_ver
      end
    else
      local rpc_summary, rpc_ver, rpc_exchange, rpc_conclusive, try_message, rpc_connected =
        probe_jsonrpc_endpoint(host, port, path, headers, method, rpc_payload, checks)
      if rpc_connected then
        any_connected = true
      end
      if rpc_conclusive then
        return rpc_summary, rpc_ver, checks, rpc_exchange
      end

      if try_message then
        local msg_summary, msg_ver, msg_exchange, msg_conclusive =
          probe_direct_message(host, port, path, headers, probe_message, checks)
        if msg_conclusive then
          return msg_summary, msg_ver or rpc_ver, checks, msg_exchange
        elseif msg_exchange and not best_exchange then
          best_summary = msg_summary
          best_ver = msg_ver or rpc_ver
          best_exchange = msg_exchange
        elseif rpc_exchange and not best_exchange then
          best_summary = rpc_summary
          best_ver = rpc_ver
          best_exchange = rpc_exchange
        end
      elseif rpc_summary and not best_summary then
        best_summary = rpc_summary
        best_ver = rpc_ver
      end
    end

    if i == 1 and not any_connected then
      return "Unresponsive / Filtered", nil, checks, nil
    end
  end

  if best_summary then
    return best_summary, best_ver, checks, best_exchange
  end
  return "Unresponsive / Filtered", nil, checks, nil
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
  local custom_endpoint = stdnse.get_script_args(SCRIPT_NAME .. ".endpoint")
  local custom_message = stdnse.get_script_args(SCRIPT_NAME .. ".message")
  local do_probe = parse_bool(stdnse.get_script_args(SCRIPT_NAME .. ".probe"))
    or non_empty_string(custom_endpoint)
    or non_empty_string(custom_message)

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

  -- Optional probe of the preferred HTTP interface and common A2A endpoints
  if do_probe and (#interfaces > 0 or non_empty_string(custom_endpoint)) then
    local target_iface = interfaces[1]
    if target_iface then
      -- Prefer the first non-GRPC interface if the primary is GRPC
      for _, iface in ipairs(interfaces) do
        if (iface.binding or "JSONRPC"):upper() ~= "GRPC" then
          target_iface = iface
          break
        end
      end
    else
      target_iface = {
        url = "/",
        binding = "JSONRPC",
        protocol_version = primary_proto_ver,
      }
    end
    local probe_result, probe_header_ver, probe_checks, probe_exchange = probe_interface(
      host, port, target_iface, version_family, primary_proto_ver, supports_extended,
      custom_endpoint, custom_message
    )
    if non_empty_string(probe_header_ver) and not primary_proto_ver then
      output["Protocol Version"] = probe_header_ver .. " (from probe header)"
    end
    output["Endpoint Probe"] = probe_result
    if type(probe_checks) == "table" and #probe_checks > 0 then
      output["Endpoint Checks"] = probe_checks
    end
    if probe_exchange then
      output["Probe Exchange"] = probe_exchange
    end
  end

  return output
end
