import test from 'node:test';
import assert from 'node:assert/strict';
import { isPublicAddress, isPublicIpv4, isPublicIpv6 } from './ssrf.js';

const blockedIpv4 = [
  ['0.0.0.0', '0.x network'],
  ['0.255.255.255', '0.x network upper bound'],
  ['10.0.0.0', 'RFC 1918 10/8 lower bound'],
  ['10.255.255.255', 'RFC 1918 10/8 upper bound'],
  ['127.0.0.1', 'loopback'],
  ['127.255.255.255', 'loopback upper bound'],
  ['169.254.0.1', 'link-local lower bound'],
  ['169.254.255.255', 'link-local upper bound (cloud metadata range)'],
  ['172.16.0.0', 'RFC 1918 172.16/12 lower bound'],
  ['172.31.255.255', 'RFC 1918 172.16/12 upper bound'],
  ['192.168.0.0', 'RFC 1918 192.168/16 lower bound'],
  ['192.168.255.255', 'RFC 1918 192.168/16 upper bound'],
  ['100.64.0.0', 'CGNAT 100.64/10 lower bound'],
  ['100.127.255.255', 'CGNAT 100.64/10 upper bound'],
  ['192.0.0.0', 'IETF protocol assignments 192.0.0.0/24 lower bound'],
  ['192.0.0.255', 'IETF protocol assignments 192.0.0.0/24 upper bound'],
  ['192.0.2.0', 'TEST-NET-1 192.0.2.0/24 lower bound'],
  ['192.0.2.255', 'TEST-NET-1 192.0.2.0/24 upper bound'],
  ['192.88.99.0', '6to4 relay anycast lower bound'],
  ['192.88.99.255', '6to4 relay anycast upper bound'],
  ['198.18.0.0', 'benchmarking 198.18/15 lower bound'],
  ['198.19.255.255', 'benchmarking 198.18/15 upper bound'],
  ['198.51.100.0', 'TEST-NET-2 lower bound'],
  ['198.51.100.255', 'TEST-NET-2 upper bound'],
  ['203.0.113.0', 'TEST-NET-3 lower bound'],
  ['203.0.113.255', 'TEST-NET-3 upper bound'],
  ['224.0.0.0', 'multicast and reserved lower bound'],
  ['255.255.255.255', 'broadcast']
];

const publicIpv4 = [
  ['1.0.0.0', 'first public unicast block'],
  ['1.1.1.1', 'public resolver'],
  ['8.8.8.8', 'public resolver'],
  ['9.255.255.255', 'just below 10/8'],
  ['11.0.0.0', 'just above 10/8'],
  ['126.255.255.255', 'just below 127/8'],
  ['169.253.255.255', 'just below link-local'],
  ['172.15.255.255', 'just below 172.16/12'],
  ['172.32.0.0', 'just above 172.31/12'],
  ['192.169.0.0', 'just above 192.168/16'],
  ['192.0.1.1', 'just outside 192.0.0.0/24'],
  ['192.0.3.1', 'just outside 192.0.2.0/24'],
  ['192.88.98.255', 'just below 6to4 relay block'],
  ['198.17.255.255', 'just below benchmarking range'],
  ['198.20.0.0', 'just above benchmarking range'],
  ['198.51.101.1', 'just above TEST-NET-2'],
  ['203.0.114.1', 'just above TEST-NET-3'],
  ['100.63.255.255', 'just below CGNAT range (100.x boundary)'],
  ['100.128.0.0', 'just above CGNAT range (100.x boundary)'],
  ['223.255.255.255', 'just below multicast']
];

const blockedIpv6 = [
  ['::1', 'loopback (outside 2000::/3)'],
  ['fe80::1', 'link-local (outside 2000::/3)'],
  ['fc00::1', 'unique local (outside 2000::/3)'],
  ['2002:7f00:1::', '6to4 embedding 127.0.0.1 (excluded by 2002::/16)'],
  ['2001:db8::1', 'documentation range 2001:db8::/32']
];

const publicIpv6 = [
  ['2606:4700:4700::1111', 'public Cloudflare resolver']
];

const invalidAddresses = [
  ['', 'empty string'],
  [null, 'null'],
  [undefined, 'undefined'],
  ['1.2.3', 'IPv4 with three octets'],
  ['256.1.1.1', 'IPv4 octet above 255'],
  ['abc', 'non-numeric text']
];

for (const [address, label] of blockedIpv4) {
  test(`isPublicIpv4 rejects ${address} (${label})`, () => {
    assert.equal(isPublicIpv4(address), false);
    assert.equal(isPublicAddress(address), false);
  });
}

for (const [address, label] of publicIpv4) {
  test(`isPublicIpv4 accepts ${address} (${label})`, () => {
    assert.equal(isPublicIpv4(address), true);
    assert.equal(isPublicAddress(address), true);
  });
}

for (const [address, label] of blockedIpv6) {
  test(`isPublicIpv6 rejects ${address} (${label})`, () => {
    assert.equal(isPublicIpv6(address), false);
    assert.equal(isPublicAddress(address), false);
  });
}

for (const [address, label] of publicIpv6) {
  test(`isPublicIpv6 accepts ${address} (${label})`, () => {
    assert.equal(isPublicIpv6(address), true);
    assert.equal(isPublicAddress(address), true);
  });
}

test('IPv4-mapped IPv6 ::ffff:127.0.0.1 is rejected because the dotted form does not parse as IPv6 (not by an explicit mapped-address check)', () => {
  assert.equal(isPublicIpv6('::ffff:127.0.0.1'), false);
  assert.equal(isPublicAddress('::ffff:127.0.0.1'), false);
});

for (const [value, label] of invalidAddresses) {
  test(`isPublicAddress rejects invalid input: ${label}`, () => {
    assert.equal(isPublicAddress(value), false);
  });
}
