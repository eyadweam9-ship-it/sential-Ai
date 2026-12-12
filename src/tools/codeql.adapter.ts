import { SecurityToolAdapter, ToolInput, ToolExecutionResult } from './security-tool.interface';

/**
 * CodeQL is not bundled: its licence restricts use on closed-source projects, and its database build
 * is heavy. Deep static analysis is provided by the real Semgrep engine instead. This adapter never
 * fabricates findings; it reports honestly that CodeQL did not run.
 */
export class CodeqlAdapter implements SecurityToolAdapter {
  readonly name = 'CODEQL';
  readonly version = 'not-installed';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['FILE_ZIP', 'HYBRID'];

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
      skippedReason: 'CodeQL is not installed (licence and database-build constraints). Static analysis is handled by Semgrep.',
    };
  }
}
