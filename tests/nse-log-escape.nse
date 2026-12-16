local nmap = require "nmap"
local stdnse = require "stdnse"

description = "Probe NSE logging. help NSELOGESCAPEHELP \27[2J must be escaped before it reaches a terminal.\n"

---
-- @usage
-- nmap -v --script tests/nse-log-escape.nse
--
-- @output
-- NSE: NSELOGESCAPE lab \x1B[2J marker\x00tail

author = "KVR Vishnu"

license = "Same as Nmap--See https://nmap.org/book/man-legal.html"

categories = {"safe"}

prerule = function()
  return true
end

action = function()
  local payload = "NSELOGESCAPE lab \27[2J marker\0tail"
  nmap.log_write("stdout", payload)
  nmap.log_write("stderr", payload)
  stdnse.verbose1("PORT response: %d %s", 500, payload)
  return "ok"
end
