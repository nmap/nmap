local geoip = require "geoip"
local http = require "http"
local ipOps = require "ipOps"
local json = require "json"
local oops = require "oops"
local stdnse = require "stdnse"

description = [[
Tries to identify the physical location of an IP address using the
InternetData geolocation web service
(https://internetdata.io/?utm_source=github&utm_medium=referral&utm_campaign=integration-nmap).

No API key is needed for the country. The city, region, and coordinates, which
the ip-geolocation-map-* scripts need, are only returned with the API key of a
paid plan. Lookups are subject to a quota.
]]

---
-- @usage
-- nmap --script ip-geolocation-internetdata <target>
-- nmap --script ip-geolocation-internetdata <target> --script-args ip-geolocation-internetdata.apikey=<API_key>
--
-- @args ip-geolocation-internetdata.apikey A string specifying the API key to
--       use with this service (optional)
--
-- @output
-- | ip-geolocation-internetdata:
-- | coordinates: 37.5384, -121.99
-- |_location: Fremont, California, United States
--
-- @xmloutput
-- <elem key="latitude">37.5384</elem>
-- <elem key="longitude">-121.99</elem>
-- <elem key="city">Fremont</elem>
-- <elem key="region">California</elem>
-- <elem key="country">United States</elem>
--
-- @see ip-geolocation-geoplugin.nse
-- @see ip-geolocation-ipinfodb.nse
-- @see ip-geolocation-map-bing.nse
-- @see ip-geolocation-map-google.nse
-- @see ip-geolocation-map-kml.nse
-- @see ip-geolocation-maxmind.nse

author = "Uman Shahzad"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery","external","safe"}


hostrule = function(host)
  local is_private, err = ipOps.isPrivate( host.ip )
  if is_private == nil then
    stdnse.debug1("not running: Error in Hostrule: %s.", err )
    return false
  end
  return not is_private
end

-- Error messages by HTTP status
local errors = {
  [401] = "The InternetData API key is not valid",
  [429] = "The InternetData lookup quota has been used up",
}

local internetdata = function(ip)
  local options = {scheme = "https", any_af = true, header = {}}
  local api_key = stdnse.get_script_args(SCRIPT_NAME..".apikey")
  if api_key then
    options.header["Authorization"] = "Bearer " .. api_key
  end

  local response = http.get("api.internetdata.io", 443, "/" .. ip, options)
  if response.status ~= 200 then
    return false, oops.err(errors[response.status]
      or ("Unexpected response from api.internetdata.io: %s"):format(response["status-line"]))
  end

  local stat, result = oops.raise(
    "Unable to parse api.internetdata.io response",
    json.parse(response.body))
  if not stat then
    return stat, result
  end

  local loc = result.location
  if not loc or loc.country_name == "" then
    stdnse.debug1("No location for %s", ip)
    return true, nil
  end

  local output = geoip.Location:new()
  output:set_country(loc.country_name)
  output:set_region(loc.region)
  output:set_city(loc.city)
  if loc.latitude and loc.longitude then
    output:set_latitude(loc.latitude)
    output:set_longitude(loc.longitude)
    geoip.add(ip, loc.latitude, loc.longitude)
  end

  return true, output
end

action = function(host)
  return oops.output(internetdata(host.ip))
end
