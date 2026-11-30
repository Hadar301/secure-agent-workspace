import fs from 'node:fs';
// The replacement descriptor is close-on-exec. Close the inherited one before
// OpenClaw starts, and remove this one-time preload from all later children.
if (process.env.SAW_BROWSER_CONFIG_FD !== '3') throw new Error('BrowserProofDescriptorRejected');
const source = '/proc/self/fd/3';
if (!fs.readlinkSync(source).includes('memfd:saw-browser-config')) throw new Error('BrowserProofDescriptorRejected');
const descriptor = fs.openSync(source, fs.constants.O_RDONLY);
fs.closeSync(3);
delete process.env.SAW_BROWSER_CONFIG_FD;
delete process.env.NODE_OPTIONS;
process.env.OPENCLAW_CONFIG_PATH = '/proc/self/fd/' + descriptor;
