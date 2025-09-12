import { X509Certificate } from 'crypto';
import * as vscode from 'vscode';

// https://code.visualstudio.com/api/extension-guides/custom-editors
export class ListOfCertsEditorProvider implements vscode.CustomReadonlyEditorProvider {

	private static readonly VIEW_TYPE = 'crypt-viewer.list-of-certs';

	constructor(
		private readonly _context: vscode.ExtensionContext
	) { }

	public static register(context: vscode.ExtensionContext): vscode.Disposable {
		const provider = new ListOfCertsEditorProvider(context);
		const providerRegistration = vscode.window.registerCustomEditorProvider(ListOfCertsEditorProvider.VIEW_TYPE, provider, {
			supportsMultipleEditorsPerDocument: true,
			webviewOptions: {
				enableFindWidget: true,
			},
		});
		return providerRegistration;
	}

	async openCustomDocument(
		uri: vscode.Uri,
		_openContext: vscode.CustomDocumentOpenContext,
		_token: vscode.CancellationToken,
	): Promise<vscode.CustomDocument> {
		return ListOfCertsDocument.new(uri);
	}

	async resolveCustomEditor(
		document: ListOfCertsDocument,
		webviewPanel: vscode.WebviewPanel,
		_token: vscode.CancellationToken,
	): Promise<void> {
		webviewPanel.webview.options = {
			enableScripts: true,
		};
		const htmlURI = vscode.Uri.joinPath(this._context.extensionUri, 'src/view/list-of-certs.html');
		const htmlBytes = await vscode.workspace.fs.readFile(htmlURI);
		webviewPanel.webview.html = Buffer.from(htmlBytes).toString('utf8');
		webviewPanel.webview.postMessage({
			type: 'load',
			x509summaries: Array.from(document.summaries.entries()),
		});
	}
}

export class ListOfCertsDocument implements vscode.CustomDocument {
	constructor(
		readonly uri: vscode.Uri,
		readonly x509s: Map<string,X509Certificate>,
		readonly summaries: Map<string,CertSummary>,
	) { }

	static async new(uri: vscode.Uri): Promise<ListOfCertsDocument> {
		// FIXME Handle errors
		// FIXME Handle other formats
		const buf = await vscode.workspace.fs.readFile(uri);
		const x509s = ListOfCertsDocument.certsFromPEM(buf);
		const summaries = new Map();
		for (const [alias, x509] of x509s.entries()) {
			summaries.set(alias, new CertSummary(x509));
		}
		const doc = new ListOfCertsDocument(uri, x509s, summaries);
		return doc;
	}

	static certsFromPEM(buf: Uint8Array): Map<string,X509Certificate> {
		const x509s = new Map();
		let head = 0;
		while (head < buf.length) {
			const i = buf.subarray(head).findIndex(v => v == 0x0A);
			const line = Buffer.copyBytesFrom(buf, head, i).toString('ascii');
			if (line.indexOf('-BEGIN CERTIFICATE-') < 0) {
				head += i + 1;
				continue;
			}
			let tail = head + i + 1;
			while (tail < buf.length) {
				const ii = buf.subarray(tail).findIndex(v => v == 0x0A);
				const line = Buffer.copyBytesFrom(buf, tail, ii).toString('ascii');
				tail += ii + 1;
				if (line.indexOf('-END CERTIFICATE-') < 0) {
					continue;
				}
				const x509 = new X509Certificate(buf.subarray(head, tail));
				// Other formats might have better aliases
				const alias = 'cert-' + x509s.size;
				x509s.set(alias, x509);
				head = tail;
				break;
			}
		}
		return x509s;
	}

	dispose(): void {
	}
}

class CertSummary {
	subject: string;
	notBefore: string;
	notAfter: string;
	sans: string[];
	fingerprint256: string;

	constructor(x509: X509Certificate) {
		this.subject = x509.subject;
		this.notBefore = CertSummary.toISO8601(x509.validFrom);
		this.notAfter = CertSummary.toISO8601(x509.validTo);
		// FIXME Parse this per Node's spec
		this.sans = [x509.subjectAltName || ""];
		this.fingerprint256 = x509.fingerprint256;
	}

	/**
	 * Replacement for `.validFromDate.toISOString()` since that is not
	 * available yet.
	 */
	private static toISO8601(d: string): string {
		let [mon, dd, hhmmss, yyyy, tz] = d.split(' ').filter(s => s.length > 0);
		let MM = '00';
		switch (mon) {
			case 'Jan': MM = '01'; break;
			case 'Feb': MM = '02'; break;
			case 'Mar': MM = '03'; break;
			case 'Apr': MM = '04'; break;
			case 'May': MM = '05'; break;
			case 'Jun': MM = '06'; break;
			case 'Jul': MM = '07'; break;
			case 'Aug': MM = '08'; break;
			case 'Sep': MM = '09'; break;
			case 'Oct': MM = '10'; break;
			case 'Nov': MM = '11'; break;
			case 'Dec': MM = '12'; break;
		}
		while (dd.length < 2) dd = '0' + dd;
		return yyyy + '-' + MM + '-' + dd + ' ' + hhmmss + ' ' + tz;
	}
}
