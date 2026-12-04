/** SDK-selected executable entry; the author module is imported after admission. */
import {serveSelectedApplication} from './selected-application.js';

const [rawConfiguration, rawRuntime] = process.argv.slice(2);
if (rawConfiguration === undefined || rawRuntime === undefined) {
  throw new Error('Selected application requires distinct inherited descriptors');
}
if (process.platform === 'win32') {
  const handleMatch = /^win32-handle:([1-9][0-9]*)$/.exec(rawRuntime);
  if (rawConfiguration !== '0' || handleMatch?.[1] === undefined) {
    throw new Error('Selected application requires stdin configuration and an inherited selection handle');
  }
  await serveSelectedApplication(0, handleMatch[1]);
} else {
  const configuration = Number(rawConfiguration);
  const runtime = Number(rawRuntime);
  if (!Number.isSafeInteger(configuration) || !Number.isSafeInteger(runtime)
      || configuration < 0 || runtime < 0 || configuration === runtime) {
    throw new Error('Selected application requires distinct inherited descriptors');
  }
  await serveSelectedApplication(configuration, runtime);
}
