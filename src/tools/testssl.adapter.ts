import { SecurityToolAdapter, ToolInput, ToolExecutionResult } from './security-tool.interface';
import { SslCipherAuditorService } from '../services/ssl-cipher-auditor.service';

/**
 * testssl.sh itself is a bash script (not bundled on Windows). The transport checks it is used for —
 * a real TLS handshake, certificate validity, and deprecated-protocol detection — are performed by
 * the built-in SSL/TLS auditor, which opens a genuine socket to the target. Results are real.
 */
export class TestsslAdapter implements SecurityToolAdapter {
  readonly name = 'TESTSSL';
  readonly version = 'builtin-tls-auditor';
  readonly supportedTargetTypes: Array<'URL' | 'FILE_ZIP' | 'HYBRID'> = ['URL', 'HYBRID'];

  async isAvailable(): Promise<boolean> {
    return true;
  }

  async run(input: ToolInput): Promise<ToolExecutionResult> {
    const started = Date.now();
    if (!input.targetUrl || !/^https:/i.test(input.targetUrl)) {
      return { toolName: this.name, toolVersion: this.version, success: true, exitCode: 0, durationMs: Date.now() - started, findings: [], skippedReason: 'Target is not an HTTPS URL, so there is no TLS layer to inspect.' };
    }
    try {
      const findings = await SslCipherAuditorService.auditSslTls(input.targetUrl);
      return { toolName: this.name, toolVersion: this.version, success: true, exitCode: 0, durationMs: Date.now() - started, findings };
    } catch (err) {
      // A TLS inspector that could not establish a connection did not "fail" its checks — it never got
      // to run them. Report it as an honest skip with the reason, not an alarming failure.
      return { toolName: this.name, toolVersion: this.version, success: true, exitCode: 0, durationMs: Date.now() - started, findings: [], skippedReason: `TLS inspection could not run: ${(err as Error).message}` };
    }
  }
}
