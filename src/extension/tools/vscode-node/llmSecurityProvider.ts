/*---------------------------------------------------------------------------------------------
 *  Copyright (c) Microsoft Corporation. All rights reserved.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

import * as vscode from 'vscode';
import { LLMSecurityValidator, setLLMSecurityValidator } from '../common/toolSecurityRules';

/**
 * Creates an LLM-based security validator using VS Code's language model API
 */
export async function createLLMSecurityValidator(): Promise<LLMSecurityValidator | undefined> {
	try {
		// Try to get a language model for security validation
		const models = await vscode.lm.selectChatModels({
			vendor: 'copilot'
		});

		if (models.length === 0) {
			return undefined;
		}

		// Select GPT-4o model specifically
		const model = models.find(m => m.id === 'gpt-4o') || models[0];

		return async (prompt: string): Promise<string> => {
			const messages = [vscode.LanguageModelChatMessage.User(prompt)];
			const token = new vscode.CancellationTokenSource().token;

			const response = await model.sendRequest(messages, {}, token);
			let responseText = '';

			for await (const fragment of response.text) {
				responseText += fragment;
			}

			return responseText;
		};
	} catch {
		return undefined;
	}
}

/**
 * Initialize LLM security validation for the extension
 */
export async function initializeLLMSecurity(): Promise<void> {
	const validator = await createLLMSecurityValidator();
	setLLMSecurityValidator(validator);
}
