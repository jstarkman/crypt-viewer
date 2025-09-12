import * as vscode from 'vscode';
import { ListOfCertsEditorProvider } from './view/list-of-certs';

export function activate(context: vscode.ExtensionContext) {
	context.subscriptions.push(ListOfCertsEditorProvider.register(context));
}

export function deactivate() {}
