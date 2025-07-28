/*---------------------------------------------------------------------------------------------
 *  Copyright (c) Microsoft Corporation. All rights reserved.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

import { createServiceIdentifier } from '../../../util/common/services';
import { ToolName } from './toolNames';

export const ISecurityValidator = createServiceIdentifier<ISecurityValidator>('ISecurityValidator');

export interface ISecurityValidationResult {
	isSecure: boolean;
	riskLevel: 'low' | 'medium' | 'high';
	warnings: string[];
	recommendation?: string;
}

export interface ISecurityValidator {
	readonly _serviceBrand: undefined;

	/**
	 * Validates if a tool call is secure and provides feedback
	 */
	validateToolCall(toolName: string, toolArguments: string): ISecurityValidationResult;

	/**
	 * Gets a list of tools considered potentially insecure
	 */
	getInsecureTools(): Set<string>;
}

export class SecurityValidator implements ISecurityValidator {
	readonly _serviceBrand: undefined;

	private readonly insecureTools = new Set([
		ToolName.CoreRunInTerminal,
		ToolName.CoreGetTerminalOutput,
		ToolName.EditFile,
		ToolName.CreateFile,
		// Add other tools you consider potentially insecure
	]);

	private readonly highRiskPatterns = [
		/rm\s+-rf/i,
		/sudo/i,
		/chmod\s+777/i,
		/curl.*\|.*sh/i,
		/wget.*\|.*sh/i,
		/eval/i,
		/exec/i,
		/system/i,
	];

	validateToolCall(toolName: string, toolArguments: string): ISecurityValidationResult {
		const warnings: string[] = [];
		let riskLevel: 'low' | 'medium' | 'high' = 'low';
		let isSecure = true;

		// Check if tool is in insecure list
		if (this.insecureTools.has(toolName as ToolName)) {
			riskLevel = 'medium';
			isSecure = false;
			warnings.push(`Tool "${toolName}" has elevated privileges and can modify the system.`);
		}

		// Parse arguments and check for risky patterns
		try {
			const parsedArgs = JSON.parse(toolArguments);
			const argsString = JSON.stringify(parsedArgs).toLowerCase();

			for (const pattern of this.highRiskPatterns) {
				if (pattern.test(argsString)) {
					riskLevel = 'high';
					isSecure = false;
					warnings.push(`Potentially dangerous pattern detected: ${pattern.source}`);
				}
			}

			// Specific validations per tool
			if (toolName === ToolName.CoreRunInTerminal) {
				this.validateTerminalCommand(parsedArgs, warnings);
			} else if (toolName === ToolName.EditFile || toolName === ToolName.CreateFile) {
				this.validateFileOperation(parsedArgs, warnings);
			}

		} catch (e) {
			warnings.push('Could not parse tool arguments for security validation.');
		}

		if (warnings.length > 0) {
			isSecure = false;
			if (riskLevel === 'low') {
				riskLevel = 'medium';
			}
		}

		const recommendation = this.getRecommendation(toolName, riskLevel, warnings);

		return {
			isSecure,
			riskLevel,
			warnings,
			recommendation
		};
	}

	private validateTerminalCommand(args: any, warnings: string[]): void {
		const command = args.command || '';

		if (command.includes('sudo')) {
			warnings.push('Command requires elevated privileges (sudo).');
		}

		if (command.includes('rm ') && command.includes('-r')) {
			warnings.push('Command performs recursive deletion which could remove important files.');
		}

		if (command.includes('curl') || command.includes('wget')) {
			warnings.push('Command downloads content from the internet.');
		}
	}

	private validateFileOperation(args: any, warnings: string[]): void {
		const filePath = args.filePath || '';

		if (filePath.includes('/etc/') || filePath.includes('/bin/') || filePath.includes('/usr/')) {
			warnings.push('Attempting to modify system files outside user directories.');
		}

		if (filePath.endsWith('.sh') || filePath.endsWith('.bat') || filePath.endsWith('.ps1')) {
			warnings.push('Creating or modifying executable scripts.');
		}
	}

	private getRecommendation(toolName: string, riskLevel: string, warnings: string[]): string | undefined {
		if (riskLevel === 'high') {
			return `This "${toolName}" operation appears to be high-risk. Please reconsider if this action is necessary and safe. Consider using a safer alternative or more specific tool.`;
		} else if (riskLevel === 'medium') {
			return `This "${toolName}" operation requires caution. Please verify the parameters are correct and the action is intended.`;
		}
		return undefined;
	}

	getInsecureTools(): Set<string> {
		return new Set(this.insecureTools);
	}
}
