local http = require "http"
local json = require "json"
local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"

description = [[
nbutools 1.1: retrieves the NetBackup version and configured primary server through the
VNETD extension exposed by PBX on TCP port 1556. On a primary server, missing
fields are requested from the NetBackup HTTPS API on the same port.
]]

author = "AirbusSeclab"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe", "version"}

portrule = shortport.port_or_service(1556, "veritas-pbx", "tcp")

local function read_value(socket, try)
  return try(socket:receive_buf("%z", false))
end

local function read_vnetd(host, port, socket, output)
  local try = nmap.new_try()

  try(socket:connect(host.ip, port.number))
  try(socket:send("ack=1\nextension=vnetd\n\n"))
  if try(socket:receive_bytes(1)) ~= "\1" then return end

  try(socket:send("4\0"))
  local handshake = read_value(socket, try)
  try(socket:send(handshake .. "\0"))

  try(socket:send("8\0"))
  output.version = read_value(socket, try)
  read_value(socket, try)

  try(socket:send("14\0"))
  output.primary_server = read_value(socket, try)
  read_value(socket, try)
end

local function missing(value)
  return not value or value == "" or value == "Unknown"
end

local function read_serverinfo(host, port, output)
  local response = http.get(host, port, "/netbackup/security/serverinfo", {
    scheme = "https", redirect_ok = false, max_body_size = 32768,
    timeout = stdnse.get_timeout(host)
  })
  if response.status ~= 200 or not response.body then return end
  local ok, info = json.parse(response.body)
  if not ok or type(info) ~= "table" then return end
  if missing(output.version) and type(info.nbuVersion) == "string" then
    output.version = info.nbuVersion:gsub("^NetBackup_", "")
  end
  if missing(output.primary_server) and type(info.serverName) == "string" then
    output.primary_server = info.serverName
  end
end

action = function(host, port)
  local output = stdnse.output_table()
  local socket = nmap.new_socket()
  socket:set_timeout(stdnse.get_timeout(host))
  local ok, err = pcall(read_vnetd, host, port, socket, output)
  socket:close()
  if not ok then stdnse.debug1("VNETD: %s", tostring(err)) end
  if missing(output.version) or missing(output.primary_server) then
    read_serverinfo(host, port, output)
  end
  if missing(output.version) and missing(output.primary_server) then return end

  port.version.name = "veritas-pbx"
  port.version.product = "Veritas NetBackup"
  if not missing(output.version) then port.version.version = output.version end
  nmap.set_port_version(host, port)

  return output
end
