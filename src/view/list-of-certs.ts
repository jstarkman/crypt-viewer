import { X509Certificate } from 'crypto';
import * as child_process from 'child_process';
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
		return ListOfCertsDocument.new(uri, this);
	}

	async resolveCustomEditor(
		document: ListOfCertsDocument,
		webviewPanel: vscode.WebviewPanel,
		_token: vscode.CancellationToken,
	): Promise<void> {
		webviewPanel.webview.options = {
			enableScripts: true,
		};
		const htmlURI = this.uriUnderSrc('view', 'list-of-certs.html');
		const htmlBytes = await vscode.workspace.fs.readFile(htmlURI);
		webviewPanel.webview.html = Buffer.from(htmlBytes).toString('utf8');
		webviewPanel.webview.onDidReceiveMessage(event => {
			switch (event.type) {
				case 'full-view':
					const alias = event.alias;
					const x509 = document.x509s.get(alias);
					console.log("FIXME open new view for cert with alias", alias, "i.e.,", x509?.subject);
					break;
				default:
					break;
			}
		});
		if (document.error) {
			webviewPanel.webview.postMessage({
				type: 'error',
				message: document.error,
			});
		} else {
			webviewPanel.webview.postMessage({
				type: 'load',
				x509summaries: Array.from(document.summaries.entries()),
			});
		}
	}

	pathUnderSrc(...pathSegments: string[]): string {
		return this._context.extensionPath + '/src/' + pathSegments.join('/');
	}

	uriUnderSrc(...pathSegments: string[]): vscode.Uri {
		return vscode.Uri.joinPath(this._context.extensionUri, 'src', ...pathSegments);
	}
}

export class ListOfCertsDocument implements vscode.CustomDocument {
	constructor(
		readonly uri: vscode.Uri,
		readonly x509s: Map<string, X509Certificate>,
		readonly summaries: Map<string, CertSummary>,
		readonly error: string | undefined,
	) { }

	static async new(uri: vscode.Uri, provider: ListOfCertsEditorProvider): Promise<ListOfCertsDocument> {
		// FIXME Handle errors
		let x509s = new Map();
		let error = undefined;
		const ext = this.fileExtension(uri.path);
		switch (ext) {
			case 'cer':
			case 'crt':
			case 'pem':
				const pem = await vscode.workspace.fs.readFile(uri);
				x509s = ListOfCertsDocument.certsFromPEM(pem);
				break;
			case 'cacerts':
			case 'jks':
			case 'keystore':
			case 'truststore':
				const jdkDefaultPassword = 'changeit';
				const password = (await vscode.window.showInputBox({
					password: true,
					placeHolder: jdkDefaultPassword,
					prompt: 'Do not escape any characters; this is not a shell.',
					title: 'Password for Java keystore at ' + uri.path,
				})) || jdkDefaultPassword;
				try {
					x509s = await ListOfCertsDocument.certsFromJKS(provider.pathUnderSrc(''), uri.path, password);
				} catch (e) {
					error = '' + e;
				}
				break;
			default:
				// Should not happen since URIs should match contribution points in package.json
				error = 'Unsupported file extension ' + ext;
		}
		const summaries = new Map();
		for (const [alias, x509] of x509s.entries()) {
			summaries.set(alias, new CertSummary(x509));
		}
		const doc = new ListOfCertsDocument(uri, x509s, summaries, error);
		return doc;
	}

	private static fileExtension(path: string): string {
		const s = path.lastIndexOf('/');
		const d = path.lastIndexOf('.');
		// If a file has no extension, then the whole filename *is* the extension.
		return path.substring(Math.max(s, d) + 1);
	}

	private static certsFromPEM(buf: Uint8Array): Map<string, X509Certificate> {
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

	/**
	 * JKS == Java KeyStore, such as the JVM's `cacerts` truststore.
	 * This assumes that Java 1.8 or higher is on the system PATH.
	 */
	private static async certsFromJKS(pathClassParent: string, path: string, password: string): Promise<Map<string, X509Certificate>> {
		const ndjson: string = await new Promise((resolve, reject) => {
			const spawned = child_process.spawnSync('java', ['DumpJKS', path], {
				cwd: pathClassParent,
				encoding: 'utf8', // not all aliases use ASCII
				input: password + '\n',
				shell: false,
				windowsHide: true,
			});
			if (spawned.status == 0) {
				resolve(spawned.stdout);
			} else {
				console.error('Failed to parse JKS file at', path, 'stderr:\n', spawned.stderr);
				const i = spawned.stderr.indexOf('\n');
				reject(spawned.stderr.substring(0, i));
			}
		});
		const x509s = new Map();
		for (const json of ndjson.split('\n').filter(l => l.length > 0)) {
			const { alias, pem } = JSON.parse(json);
			const x509 = new X509Certificate(pem);
			x509s.set(alias, x509);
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
