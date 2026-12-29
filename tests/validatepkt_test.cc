#include "../tcpip.h"

#include <iostream>
#include <vector>

struct validate_test {
  const char *name;
  bool ipv6;
  u8 proto;
  unsigned int payload_len;
  bool tcp;
  bool valid;
};

static bool check_packet(bool ipv6, u8 proto, unsigned int payload_len, bool tcp)
{
  const unsigned int hdr_len = ipv6 ? 40 : 20;
  std::vector<u8> packet(hdr_len + payload_len, 0);
  if (ipv6) {
    packet[0] = 0x60;
    packet[4] = (payload_len >> 8) & 0xff;
    packet[5] = payload_len & 0xff;
    packet[6] = proto;
  } else {
    packet[0] = 0x45;
    packet[2] = ((hdr_len + payload_len) >> 8) & 0xff;
    packet[3] = (hdr_len + payload_len) & 0xff;
    packet[9] = proto;
  }
  if (tcp && payload_len >= 20)
    packet[hdr_len + 12] = 0x50;
  unsigned int len = (unsigned int) packet.size();
  return validatepkt(packet.data(), &len);
}

static const struct validate_test tests[] = {
  {"IPv4 TCP short", false, IPPROTO_TCP, 19, true, false},
  {"IPv4 TCP full", false, IPPROTO_TCP, 20, true, true},
  {"IPv4 UDP short", false, IPPROTO_UDP, 7, false, false},
  {"IPv4 UDP full", false, IPPROTO_UDP, 8, false, true},
  {"IPv4 ICMP short", false, IPPROTO_ICMP, 7, false, false},
  {"IPv4 ICMP min", false, IPPROTO_ICMP, 8, false, true},
  {"IPv6 ICMPv6 short", true, IPPROTO_ICMPV6, 7, false, false},
  {"IPv6 ICMPv6 min", true, IPPROTO_ICMPV6, 8, false, true},
  {"IPv4 SCTP short", false, IPPROTO_SCTP, 15, false, false},
  {"IPv4 SCTP min", false, IPPROTO_SCTP, 16, false, true},
  {"IPv6 SCTP short", true, IPPROTO_SCTP, 15, false, false},
  {"IPv6 SCTP min", true, IPPROTO_SCTP, 16, false, true},
};

int main()
{
  size_t num_tests = sizeof(tests) / sizeof(tests[0]);
  size_t num_fail = 0;
  for (size_t i = 0; i < num_tests; i++) {
    const struct validate_test &test = tests[i];
    if (check_packet(test.ipv6, test.proto, test.payload_len, test.tcp) != test.valid) {
      std::cout << "FAIL: " << test.name << std::endl;
      num_fail++;
    }
  }
  std::cout << "Ran " << num_tests << " tests. " << num_fail << " failures." << std::endl;
  return num_fail != 0;
}
