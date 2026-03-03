import { configSchema } from './config';
import { safeWebFetchTool } from './tools/safeFetch';
import { safeWebSearchTool } from './tools/safeSearch';
import type { PluginDefinition } from './types';
import pkg from '../package.json';

const plugin: PluginDefinition = {
  name: '@llnvd/openclaw-url-guard',
  version: pkg.version,
  tools: [safeWebFetchTool, safeWebSearchTool],
  configSchema,
};

export default plugin;
