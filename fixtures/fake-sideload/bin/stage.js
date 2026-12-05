// INERT FIXTURE — not malware. The string is not passed to a shell.
// Running this file does not change Defender and does not start a program.

const inert = 'Add-MpPreference -ExclusionPath C:\\does-not-exist';

if (false) {
  require('node:child_process').execFile('vibecodecalc.exe');
  void inert;
}
