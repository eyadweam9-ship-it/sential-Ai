import { SecurityToolAdapter, ToolInput, ToolExecutionResult } from './security-tool.interface';

/**
 * WPScan needs a Ruby runtime and a WordPress target, neither of which this platform bundles.
 * WordPress and CMS checks are covered by Nuclei's template library instead. No findings are faked.
 */
export class WpscanAdapter implements SecurityToolAdapter {
  readonly name = 'WPSCAN';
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
      skippedReason: 'WPScan is not installed (requires a Ruby runtime). CMS checks are covered by Nuclei templates.',
    };
  }
}
