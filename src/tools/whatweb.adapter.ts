import { SecurityToolAdapter, ToolInput, ToolExecutionResult } from './security-tool.interface';

/**
 * WhatWeb needs a Ruby runtime. Technology fingerprinting is covered by the real httpx binary and by
 * Nuclei's technology-detection templates, so this adapter reports honestly rather than faking output.
 */
export class WhatwebAdapter implements SecurityToolAdapter {
  readonly name = 'WHATWEB';
  readonly version = 'not-installed';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['URL', 'HYBRID'];

  async isAvailable(): Promise<boolean> {
    return false;
  }

  async run(_input: ToolInput): Promise<ToolExecutionResult> {
    return {
      toolName: this.name,
      toolVersion: this.version,
      success: true,
      exitCode: 0,
      durationMs: 0,
      findings: [],
      skippedReason: 'WhatWeb is not installed (requires a Ruby runtime). Technology detection is covered by httpx and Nuclei.',
    };
  }
}
