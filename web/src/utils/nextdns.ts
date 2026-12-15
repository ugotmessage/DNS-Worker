/** Build a personalized NextDNS DoH endpoint from a six-digit hexadecimal configuration ID. */
export function nextDnsUpstream(value: string): string | null {
  const id = value.trim().toLowerCase();
  return /^[0-9a-f]{6}$/.test(id) ? `https://dns.nextdns.io/${id}` : null;
}
