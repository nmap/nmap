---
-- Functions for the SSH-2 protocol.
--
-- @author Sven Klemm <sven@c3d2.de>
-- @copyright Same as Nmap--See https://nmap.org/book/man-legal.html

local base64 = require "base64"
local string = require "string"
local nmap = require "nmap"
local stdnse = require "stdnse"
local openssl = stdnse.silent_require "openssl"
local stringaux = require "stringaux"
local tableaux = require "tableaux"
_ENV = stdnse.module("ssh2", stdnse.seeall)

-- table holding transport layer functions
transport = {}

-- table of SSH-2 constants
local SSH2

local MODP_GROUPS = {
  -- RFC 2409
  [2] = {q = 1024, gen = 2, prime = "\z
    FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\z
    020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\z
    4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\z
    EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF"},
  -- RFC 3526
  [14] = {q = 2048, gen = 2, prime = "\z
    FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\z
    020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\z
    4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\z
    EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05\z
    98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB\z
    9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\z
    E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718\z
    3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"},
  -- RFC 3526
  [15] = {q = 3072, gen = 2, prime = "\z
    FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\z
    020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\z
    4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\z
    EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05\z
    98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB\z
    9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\z
    E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718\z
    3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33\z
    A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7\z
    ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864\z
    D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2\z
    08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"},
  -- RFC 3526
  [16] = {q = 4096, gen = 2, prime = "\z
    FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\z
    020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\z
    4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\z
    EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05\z
    98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB\z
    9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\z
    E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718\z
    3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33\z
    A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7\z
    ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864\z
    D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2\z
    08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7\z
    88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8\z
    DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2\z
    233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9\z
    93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF"},
  -- RFC 3526
  [17] = {q = 6144, gen = 2, prime = "\z
    FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\z
    020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\z
    4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\z
    EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05\z
    98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB\z
    9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\z
    E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718\z
    3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33\z
    A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7\z
    ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864\z
    D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2\z
    08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7\z
    88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8\z
    DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2\z
    233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9\z
    93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C93402849236C3FAB4D27C7026\z
    C1D4DCB2602646DEC9751E763DBA37BDF8FF9406AD9E530EE5DB382F413001AE\z
    B06A53ED9027D831179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1B\z
    DB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92EC\z
    F032EA15D1721D03F482D7CE6E74FEF6D55E702F46980C82B5A84031900B1C9E\z
    59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AA\z
    CC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76\z
    F550AA3D8A1FBFF0EB19CCB1A313D55CDA56C9EC2EF29632387FE8D76E3C0468\z
    043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DCC4024FFFFFFFFFFFFFFFF"},
  -- RFC 3526
  [18] = {q = 8192, gen = 2, prime = "\z
    FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\z
    020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\z
    4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\z
    EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05\z
    98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB\z
    9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\z
    E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718\z
    3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33\z
    A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7\z
    ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864\z
    D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2\z
    08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7\z
    88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8\z
    DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2\z
    233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9\z
    93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C93402849236C3FAB4D27C7026\z
    C1D4DCB2602646DEC9751E763DBA37BDF8FF9406AD9E530EE5DB382F413001AE\z
    B06A53ED9027D831179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1B\z
    DB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92EC\z
    F032EA15D1721D03F482D7CE6E74FEF6D55E702F46980C82B5A84031900B1C9E\z
    59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AA\z
    CC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76\z
    F550AA3D8A1FBFF0EB19CCB1A313D55CDA56C9EC2EF29632387FE8D76E3C0468\z
    043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DBE115974A3926F12FEE5E4\z
    38777CB6A932DF8CD8BEC4D073B931BA3BC832B68D9DD300741FA7BF8AFC47ED\z
    2576F6936BA424663AAB639C5AE4F5683423B4742BF1C978238F16CBE39D652D\z
    E3FDB8BEFC848AD922222E04A4037C0713EB57A81A23F0C73473FC646CEA306B\z
    4BCBC8862F8385DDFA9D4B7FA2C087E879683303ED5BDD3A062B3CF5B3A278A6\z
    6D2A13F83F44F82DDF310EE074AB6A364597E899A0255DC164F31CC50846851D\z
    F9AB48195DED7EA1B1D510BD7EE74D73FAF36BC31ECFA268359046F4EB879F92\z
    4009438B481C6CD7889A002ED5EE382BC9190DA6FC026E479558E4475677E9AA\z
    9E3050E2765694DFC81F56E880B96E7160C980DD98EDD3DFFFFFFFFFFFFFFFFF"},
}

-- Client ephemeral public values for ECDH over NIST curves (RFC 5656).
-- Each is the curve's base point G in uncompressed SEC1 encoding
-- (0x04 || X || Y), per FIPS 186-4 / SEC 2. The server validates Q_C
-- (on-curve, correct order), so random bytes cannot be used. G is a valid
-- point with private key 1; this is acceptable because fetch_host_key never
-- derives the shared secret.
local ECDH_NIST_QC = {
  ["ecdh-sha2-nistp256"] = "04\z
    6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296\z
    4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
  ["ecdh-sha2-nistp384"] = "04\z
    AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A38\z
    5502F25DBF55296C3A545E3872760AB7\z
    3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C0\z
    0A60B1CE1D7E819D7A431D7C90EA0E5F",
  ["ecdh-sha2-nistp521"] = "04\z
    00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D\z
    3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5\z
    BD66\z
    011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E\z
    662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD1\z
    6650",
}

--- Generate a random X25519 public key
--
-- RFC 8731: Q_C is a 32-byte X25519 public value. Every 32-byte string is
-- accepted by X25519 (RFC 7748 section 5); random bytes land on a low-order
-- point (all-zero shared secret, rejected by servers) with negligible
-- probability. The shared secret is never computed.
-- @return 32-byte public key
local function x25519_random_pk()
  local X25519_PK_LEN = 32
  return openssl.rand_bytes(X25519_PK_LEN)
end

--- Generate a random syntactically valid ML-KEM-768 encapsulation key
--
-- FIPS 203 section 7.2 requires the the server to run a modulus check on ek:
-- every 12-bit coefficient of the encoded t_hat vector must be below q = 3329,
-- so random bytes cannot be used. Generate k*256 = 768 random coefficients in
-- [0, q), pack them with ByteEncode12 (LE bit order, two per 3 bytes) and
-- append a random 32-byte seed rho. No secret key exists for this ek.
-- @return 1184-byte encapsulation key
local function mlkem768_random_ek()
  local MLKEM_Q = 3329
  local T_HAT_LEN = 3 * 256
  local RHO_LEN = 32
  local raw = openssl.rand_bytes(T_HAT_LEN * 2)
  local raw_chunk_fmt = "<I2I2"
  assert(#raw % raw_chunk_fmt:packsize() == 0) -- check for alignment
  local out = {}
  local pos = 1
  while pos < #raw do
    local a, b
    a, b, pos = raw_chunk_fmt:unpack(raw, pos)
    a = a % MLKEM_Q
    b = b % MLKEM_Q
    table.insert(out, string.char(a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
  end
  return table.concat(out) .. openssl.rand_bytes(RHO_LEN)
end

--- Generate a random NTRU Prime sntrup761 public key
--
-- Every 1158-byte string decodes to an element of R/q and encapsulation
-- performs no public-key validation, so random bytes are accepted.
-- The shared secret is never computed.
-- @return 1158-byte public key
local function sntrup761_random_pk()
  local SNTRUP761_PK_LEN = 1158
  return openssl.rand_bytes(SNTRUP761_PK_LEN)
end

--- Retrieve the size of the packet that is being received
--  and checks if it is fully received
--
--  This function is very similar to the function generated
--  with match.numbytes(num) function, except that this one
--  will check for the number of bytes on-the-fly, based on
--  the written on the SSH packet.
--
--  @param buffer The receive buffer
--  @return couple packet_length, packet_length or nil
--  the return is similar to the lua function string:find()
local check_packet_length = function( buffer )
  if #buffer < 4 then return nil end -- not enough data in buffer for int
  local packet_length = string.unpack( ">I4", buffer )
  local total = 4 + packet_length
  if total > #buffer then return nil end
  return total, total
end

--- Receives a complete SSH packet, even if fragmented
--
--  This function is an abstraction layer to deal with
--  checking the packet size to know if there is any more
--  data to receive.
--
--  @param socket The socket used to receive the data
--  @return status True or false
--  @return packet The packet received
transport.receive_packet = function( socket )
  local status, packet = socket:receive_buf(check_packet_length, true)
  return status, packet
end

--- Pack a multiprecision integer for sending.
-- @param bn <code>openssl</code> bignum.
-- @return Packed multiprecision integer.
transport.pack_mpint = openssl.bignum_bn2mpi or function( bn )
  local bytes, packed
  bytes = bn:num_bytes()
  packed = bn:tobin()
  if bytes > 0 and bn:num_bits() % 8 == 0 then
    bytes = bytes + 1
    packed = '\0' .. packed
  end
  return string.pack(">I4", bytes) .. packed
end

--- Build an SSH-2 packet.
-- @param payload Payload of the packet.
-- @return Packet to send on the wire.
transport.build = function( payload )
  local packet_length, padding_length
  padding_length = 8 - ( (payload:len() + 1 + 4 ) % 8 )
  -- padding length must be at least 4 bytes and is a multiple
  -- of the cipher block size or 8
  if padding_length < 4 then
    padding_length = padding_length + 8
  end
  packet_length = payload:len() + padding_length + 1
  return string.pack(">I4B", packet_length, padding_length) .. payload .. openssl.rand_pseudo_bytes(padding_length)
end

--- Extract the payload from a received SSH-2 packet.
-- @param packet Received SSH-2 packet.
-- @return Payload of the SSH-2 packet.
transport.payload = function( packet )
  if #packet < 5 then
    stdnse.debug1("Invalid SSH-2 packet length %d.", #packet)
    return nil
  end
  local packet_length, padding_length, offset = string.unpack( ">I4B", packet )
  if packet_length ~= #packet - 4 then
    stdnse.debug1("SSH-2 packet length mismatch: declared packet length is %d but actual only %d.", packet_length, #packet - 4)
    return nil
  end
  return string.sub(packet, offset, offset + packet_length - padding_length - 2)
end

--- Build a <code>kexdh_init</code> packet.
transport.kexdh_init = function( e )
  return string.pack( "B", SSH2.SSH_MSG_KEXDH_INIT) .. transport.pack_mpint( e )
end

--- Build a <code>kexdh_gex_request</code> packet.
transport.kexdh_gex_request = function( min, n, max )
  return string.pack( ">BI4I4I4", SSH2.SSH_MSG_KEX_DH_GEX_REQUEST, min, n, max )
end

--- Build a <code>kexdh_gex_init</code> packet.
transport.kexdh_gex_init = function( e )
  return string.pack( "B", SSH2.SSH_MSG_KEX_DH_GEX_INIT) .. transport.pack_mpint( e )
end

--- Build a <code>kex_ecdh_init</code> packet (RFC 5656 section 4, RFC 8731 section 3).
-- @param q_c Client ephemeral public key as a raw octet string. It is encoded
--            as an SSH <code>string</code>, not as an <code>mpint</code>.
transport.kex_ecdh_init = function( q_c )
  return string.pack( ">Bs4", SSH2.SSH_MSG_KEX_ECDH_INIT, q_c )
end

--- Build a <code>kex_hybrid_init</code> packet for PQ/T hybrid key exchange
-- (mlkem768x25519-sha256, sntrup761x25519-sha512).
-- @param pq_pk Post-quantum KEM public key (raw octets).
-- @param x25519_pk Client X25519 public key (raw octets).
transport.kex_hybrid_init = function( pq_pk, x25519_pk )
  return string.pack( ">Bs4", SSH2.SSH_MSG_KEX_HYBRID_INIT, pq_pk .. x25519_pk )
end

--- Build a <code>kex_init</code> packet.
transport.kex_init = function( options )
  options = options or {}
  local cookie = options['cookie'] or openssl.rand_bytes( 16 )
  local kex_algorithms = options['kex_algorithms'] or "diffie-hellman-group1-sha1"
  local host_key_algorithms = options['host_key_algorithms'] or "ssh-dss,ssh-rsa"
  local encryption_algorithms = options['encryption_algorithms'] or "aes128-cbc,3des-cbc,blowfish-cbc,aes192-cbc,aes256-cbc,aes128-ctr,aes192-ctr,aes256-ctr"
  local mac_algorithms = options['mac_algorithms'] or "hmac-md5,hmac-sha1,hmac-ripemd160"
  local compression_algorithms = options['compression_algorithms'] or "none"
  local languages = options['languages'] or ""

  local payload = string.pack( "B", SSH2.SSH_MSG_KEXINIT) .. cookie
  .. string.pack( ">s4s4 s4s4 s4s4 s4s4 s4s4 BI4", kex_algorithms, host_key_algorithms,
    encryption_algorithms, encryption_algorithms,
    mac_algorithms, mac_algorithms,
    compression_algorithms, compression_algorithms,
    languages, languages,
    0, 0 )

  return payload
end

--- Parse a <code>kexinit</code> package.
--
-- Returns an empty table in case of an error
transport.parse_kex_init = function( payload )
  local parsed = {}

  -- check for proper msg code
  local msg_code, offset = string.unpack( "B", payload )
  if msg_code ~= SSH2.SSH_MSG_KEXINIT then return {} end

  parsed.cookie, offset = string.unpack( "c16", payload, offset )

  local fields = {'kex_algorithms','server_host_key_algorithms',
    'encryption_algorithms_client_to_server','encryption_algorithms_server_to_client',
    'mac_algorithms_client_to_server','mac_algorithms_server_to_client',
    'compression_algorithms_client_to_server','compression_algorithms_server_to_client',
    'languages_client_to_server','languages_server_to_client'}
  for _, fieldname in pairs( fields ) do
    parsed[fieldname], offset = string.unpack( ">s4", payload, offset )
  end

  return parsed
end


--- Fetch an SSH-2 host key.
-- @param host Nmap host table.
-- @param port Nmap port table.
-- @param host_key_algo host key algorithm to use for fetching the key.
-- @return A table with the following fields: <code>key</code>,
-- <code>key_type</code>, <code>fp_input</code>, <code>bits</code>,
-- <code>full_key</code>, <code>algorithm</code>, and <code>fingerprint</code>.
fetch_host_key = function( host, port, host_key_algo )
  local socket = nmap.new_socket()
  local status = socket:connect(host, port)
  if not status then return end
  -- fetch banner
  status = socket:receive_lines(1)
  if not status then socket:close(); return end
  -- send our banner
  status = socket:send("SSH-2.0-Nmap-SSH2-Hostkey\r\n")
  if not status then socket:close(); return end

  local client_kex_algos = {
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group15-sha512",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group17-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group-exchange-sha256",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
}
  local packet = transport.build(transport.kex_init({
                   host_key_algorithms=host_key_algo,
                   kex_algorithms=table.concat(client_kex_algos, ",")}))
  status = socket:send(packet)
  if not status then socket:close(); return end

  status, packet = transport.receive_packet(socket)
  if not status then socket:close(); return end
  local kex_init = transport.parse_kex_init(transport.payload(packet))
  if not (kex_init and next(kex_init)) then socket:close(); return end

  if not tableaux.contains(stringaux.strsplit(",", kex_init.server_host_key_algorithms or ""), host_key_algo) then
    stdnse.debug2("Host key algorithm '%s' not supported by server.", host_key_algo)
    socket:close()
    return
  end

  local server_kex_algos = {}
  for algo in kex_init.kex_algorithms:gmatch("[^,]+") do
    server_kex_algos[algo] = true
  end
  local kex_algo = nil
  for _, algo in ipairs(client_kex_algos) do
    if server_kex_algos[algo] then
      kex_algo = algo
      break
    end
  end
  if not kex_algo then
    stdnse.debug2("No common key exchange algorithm.")
    socket:close()
    return
  end

  -- Each branch is expected to populate the two variables below
  local kex_payload = nil -- payload to send to the server to obtain a hostkey
  local kex_reply_code = nil -- expected reply code from the server
  if kex_algo:find("^diffie%-hellman%-group%d+") then
    local groupid = tonumber(kex_algo:match("%d+"))
    if groupid == 1 then groupid = 2 end -- SSH group1 KEX uses MODP group2
    local group = MODP_GROUPS[groupid]
    -- e = g^x mod p
    local g = openssl.bignum_dec2bn(tostring(group.gen))
    local x = openssl.bignum_pseudo_rand(group.q)
    local p = openssl.bignum_hex2bn(group.prime)
    kex_payload = transport.kexdh_init(openssl.bignum_mod_exp(g, x, p))
    kex_reply_code = SSH2.SSH_MSG_KEXDH_REPLY
  elseif kex_algo:find("^diffie%-hellman%-group%-exchange%-") then
    packet = transport.build(transport.kexdh_gex_request(1024, 1024, 8192))
    status = socket:send(packet)
    if not status then socket:close(); return end

    status, packet = transport.receive_packet(socket)
    if not status then socket:close(); return end
    local gex_reply = transport.payload(packet)
    if gex_reply:byte() ~= SSH2.SSH_MSG_KEX_DH_GEX_GROUP then
      socket:close()
      return
    end
    local _, prime, gen = string.unpack(">Bs4s4", gex_reply)
    -- e = g^x mod p
    local g = openssl.bignum_bin2bn(gen)
    local x = openssl.bignum_pseudo_rand(1024)
    local p = openssl.bignum_bin2bn(prime)
    kex_payload = transport.kexdh_gex_init(openssl.bignum_mod_exp(g, x, p))
    kex_reply_code = SSH2.SSH_MSG_KEX_DH_GEX_REPLY
  elseif kex_algo:find("^curve25519%-sha256") then
    kex_payload = transport.kex_ecdh_init(x25519_random_pk())
    kex_reply_code = SSH2.SSH_MSG_KEX_ECDH_REPLY
  elseif kex_algo:find("^ecdh%-sha2%-nistp%d+$") then
    kex_payload = transport.kex_ecdh_init(stdnse.fromhex(ECDH_NIST_QC[kex_algo]))
    kex_reply_code = SSH2.SSH_MSG_KEX_ECDH_REPLY
  elseif kex_algo == "mlkem768x25519-sha256" then
    kex_payload = transport.kex_hybrid_init(mlkem768_random_ek(),
                                            x25519_random_pk())
    kex_reply_code = SSH2.SSH_MSG_KEX_HYBRID_REPLY
  elseif kex_algo:find("^sntrup761x25519%-sha512") then
    kex_payload = transport.kex_hybrid_init(sntrup761_random_pk(),
                                            x25519_random_pk())
    kex_reply_code = SSH2.SSH_MSG_KEX_HYBRID_REPLY
  end
  assert(kex_payload and kex_reply_code, "Script proposed unsupported KEX algo")

  status = socket:send(transport.build(kex_payload))
  if not status then socket:close(); return end

  status, packet = transport.receive_packet(socket)
  if not status then socket:close(); return end
  local kex_reply = transport.payload(packet)
  socket:close()
  -- check for expected msg code
  if kex_reply:byte() ~= kex_reply_code then return end

  local key_type, bits, algorithm
  local public_host_key = string.unpack(">xs4", kex_reply)

  if host_key_algo == "ssh-dss" then
    key_type = host_key_algo
    algorithm = "DSA"
    local _, p = string.unpack( ">s4s4", public_host_key )
    bits = openssl.bignum_bin2bn( p ):num_bits()
  elseif host_key_algo == "ssh-rsa" or host_key_algo:find("^rsa%-sha2%-%d+$") then
    key_type = "ssh-rsa"
    algorithm = "RSA"
    local _, _, n = string.unpack( ">s4s4s4", public_host_key )
    bits = openssl.bignum_bin2bn( n ):num_bits()
  elseif host_key_algo:find("^ecdsa%-sha2%-nistp%d+$") then
    key_type = host_key_algo
    algorithm = "ECDSA"
    bits = host_key_algo:match("%d+$")
  elseif host_key_algo == "ssh-ed25519" then
    key_type = host_key_algo
    algorithm = "ED25519"
    bits = "256"
  elseif host_key_algo == "ssh-mldsa44-ed25519" then
    key_type = host_key_algo
    algorithm = "MLDSA44-ED25519"
    bits = "512"
  else
    stdnse.debug1("Unsupported host key algorithm: %s", host_key_algo)
  end

  return { key=base64.enc(public_host_key),
           key_type=key_type,
           fp_input=public_host_key,
           bits=bits,
           full_key=('%s %s'):format(key_type,base64.enc(public_host_key)),
           algorithm=algorithm,
           fingerprint=openssl.md5(public_host_key),
           fp_sha256=openssl.digest("sha256", public_host_key)}
end

-- constants

SSH2 = {
  SSH_MSG_DISCONNECT = 1,
  SSH_MSG_IGNORE = 2,
  SSH_MSG_UNIMPLEMENTED = 3,
  SSH_MSG_DEBUG = 4,
  SSH_MSG_SERVICE_REQUEST = 5,
  SSH_MSG_SERVICE_ACCEPT = 6,
  SSH_MSG_KEXINIT = 20,
  SSH_MSG_NEWKEYS = 21,
  SSH_MSG_KEXDH_INIT = 30,
  SSH_MSG_KEXDH_REPLY = 31,
  SSH_MSG_KEX_ECDH_INIT = 30, -- RFC 5656 section 7.1
  SSH_MSG_KEX_ECDH_REPLY = 31,
  SSH_MSG_KEX_HYBRID_INIT = 30, -- draft-ietf-sshm-mlkem-hybrid-kex
  SSH_MSG_KEX_HYBRID_REPLY = 31,

  SSH_MSG_KEX_DH_GEX_REQUEST_OLD = 30,
  SSH_MSG_KEX_DH_GEX_REQUEST = 34,
  SSH_MSG_KEX_DH_GEX_GROUP = 31,
  SSH_MSG_KEX_DH_GEX_INIT = 32,
  SSH_MSG_KEX_DH_GEX_REPLY = 33,
}


local unittest = require "unittest"
if not unittest.testing() then
  return _ENV
end

test_suite = unittest.TestSuite:new()

local mpints = {
  {"0",               "\x00\x00\x00\x00"},
  {"9a378f9b2e332a7", "\x00\x00\x00\x08\x09\xa3\x78\xf9\xb2\xe3\x32\xa7"},
  {"80",              "\x00\x00\x00\x02\x00\x80"},
  --[[ RFC 4251 says negative numbers are 2's complement, but OpenSSL doesn't do that
  {"-1234",           "\x00\x00\x00\x02\xed\xcc"},
  {"-deadbeef",       "\x00\x00\x00\x05\xff\x21\x52\x41\x11"},
  ]]--
}

for _, t in ipairs(mpints) do
  local bn = openssl.bignum_hex2bn(t[1])
  test_suite:add_test(unittest.equal(transport.pack_mpint(bn), t[2]), ("pack mpint 0x%s"):format(t[1]))
end

return _ENV;
