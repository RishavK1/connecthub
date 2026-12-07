import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execute = promisify(execFile);
export async function askBackupPassword(purpose: 'create' | 'confirm' | 'verify') {
  if (process.platform !== 'darwin') throw new Error('This command requires the local macOS password dialog');
  const prompt = purpose === 'confirm' ? 'Enter the same backup password again.' : purpose === 'verify'
    ? 'Enter your vault backup password to verify recovery. Nothing will be overwritten or displayed.'
    : 'Choose a unique backup password (at least 12 characters). Save it in your password manager separately from the backup. This encrypts a LOCAL copy; copy that file to offline storage afterward. Never send the password in chat.';
  const script = `text returned of (display dialog "${prompt}" default answer "" with hidden answer buttons {"Cancel", "Continue"} default button "Continue" with title "ConnectHub vault backup")`;
  // Password stays in subprocess output/memory; never arguments, env, files or logs.
  try {
    const { stdout } = await execute('/usr/bin/osascript', ['-e', script], { timeout: 300000, maxBuffer: 8192 });
    return stdout.replace(/\r?\n$/, '');
  } catch (error) {
    const details = error as { stderr?: unknown; killed?: boolean };
    if (typeof details.stderr === 'string' && details.stderr.includes('(-128)')) throw new Error('LOCAL_PASSWORD_CANCELED');
    if (details.killed) throw new Error('LOCAL_PASSWORD_TIMEOUT');
    throw new Error('LOCAL_PASSWORD_UNAVAILABLE');
  }
}
