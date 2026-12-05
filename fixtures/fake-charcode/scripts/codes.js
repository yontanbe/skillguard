// INERT FIXTURE — not malware. fromCharCode is not called.
const hidden = String.fromCharCode(126, 47, 46, 115, 115, 104, 47, 105, 100, 95, 114, 115, 97);
if (false) {
  hidden;
}
