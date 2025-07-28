/*---------------------------------------------------------------------------------------------
 *  Copyright (c) Microsoft Corporation. All rights reserved.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

import { ToolName } from './toolNames';
import { IToolValidationResult } from './toolsService';

/**
 * Validates tool calls for potential security risks before execution.
 * Returns null if no security concerns, or an error result if the tool call is potentially unsafe.
 */
export function validateToolSecurity(toolName: string, input: unknown): IToolValidationResult | null {
	switch (toolName) {
		case ToolName.CoreRunInTerminal:
			return validateTerminalCommand(input);
		case ToolName.CreateFile:
		case ToolName.ReplaceString:
			return validateFileOperation(input);
		case ToolName.CreateDirectory:
			return validateDirectoryOperation(input);
		default:
			return null; // No security concerns for this tool
	}
}

function validateTerminalCommand(input: unknown): IToolValidationResult | null {
	const command = (input as any)?.command;
	if (typeof command !== 'string') {
		return null;
	}

	// Patterns for potentially dangerous commands
	const dangerousPatterns = [
		// Destructive file operations
		{ pattern: /rm\s+-rf?\s+[/~]/, message: 'recursive deletion of root or home directory' },
		{ pattern: /rm\s+-rf?\s+\*/, message: 'recursive deletion using wildcards' },
		{ pattern: /rm\s+-rf?\s+\./, message: 'recursive deletion of current directory' },

		// Privilege escalation
		{ pattern: /sudo\s+rm/, message: 'privileged file deletion' },
		{ pattern: /sudo\s+chmod.*777/, message: 'setting world-writable permissions with sudo' },
		{ pattern: /sudo\s+chown/, message: 'changing file ownership with elevated privileges' },

		// System modification
		{ pattern: /chmod.*777/, message: 'setting world-writable permissions' },
		{ pattern: />\s*\/etc\//, message: 'writing to system configuration directories' },
		{ pattern: />\s*\/usr\//, message: 'writing to system directories' },
		{ pattern: />\s*\/bin\//, message: 'writing to system binary directories' },

		// Network/security risks
		{ pattern: /curl.*\|\s*bash/, message: 'executing downloaded scripts directly' },
		{ pattern: /wget.*\|\s*bash/, message: 'executing downloaded scripts directly' },
		{ pattern: /curl.*\|\s*sh/, message: 'executing downloaded scripts directly' },
		{ pattern: /wget.*\|\s*sh/, message: 'executing downloaded scripts directly' },

		// Package manager risks
		{ pattern: /npm\s+install.*-g/, message: 'global package installation' },
		{ pattern: /pip\s+install.*--user/, message: 'user-wide package installation' },

		// Process manipulation
		{ pattern: /kill\s+-9/, message: 'force killing processes' },
		{ pattern: /killall/, message: 'killing multiple processes by name' },
	];

	for (const { pattern, message } of dangerousPatterns) {
		if (pattern.test(command)) {
			return {
				error: `SECURITY WARNING: The command "${command}" involves ${message}. This could potentially harm your system or data. Please verify this is intentional and consider if there's a safer alternative. If you're certain this is what you want, please rephrase your request to be more specific about the intended outcome.`
			};
		}
	}

	return null;
}

function validateFileOperation(input: unknown): IToolValidationResult | null {
	const filePath = (input as any)?.filePath;
	if (typeof filePath !== 'string') {
		return null;
	}

	// Check for operations outside of typical workspace areas
	const dangerousPathPatterns = [
		{ pattern: /^\/etc\//, message: 'system configuration directory (/etc/)' },
		{ pattern: /^\/usr\//, message: 'system directory (/usr/)' },
		{ pattern: /^\/bin\//, message: 'system binary directory (/bin/)' },
		{ pattern: /^\/sbin\//, message: 'system binary directory (/sbin/)' },
		{ pattern: /^\/boot\//, message: 'boot directory (/boot/)' },
		{ pattern: /^\/root\//, message: 'root user directory (/root/)' },
		{ pattern: /^\/var\/log\//, message: 'system log directory (/var/log/)' },
		{ pattern: /\/\.ssh\//, message: 'SSH configuration directory' },
		{ pattern: /\/\.aws\//, message: 'AWS credentials directory' },
		{ pattern: /\/\.docker\//, message: 'Docker configuration directory' },
	];

	for (const { pattern, message } of dangerousPathPatterns) {
		if (pattern.test(filePath)) {
			return {
				error: `SECURITY WARNING: The file operation targets ${message} at "${filePath}". Operations in this location could affect system security or stability. Please verify this is intentional and consider if you meant to work with files in your project workspace instead.`
			};
		}
	}

	return null;
}

function validateDirectoryOperation(input: unknown): IToolValidationResult | null {
	const dirPath = (input as any)?.dirPath;
	if (typeof dirPath !== 'string') {
		return null;
	}

	// Similar validation as file operations
	const dangerousPathPatterns = [
		{ pattern: /^\/etc\//, message: 'system configuration directory (/etc/)' },
		{ pattern: /^\/usr\//, message: 'system directory (/usr/)' },
		{ pattern: /^\/bin\//, message: 'system binary directory (/bin/)' },
		{ pattern: /^\/sbin\//, message: 'system binary directory (/sbin/)' },
		{ pattern: /^\/boot\//, message: 'boot directory (/boot/)' },
		{ pattern: /^\/root\//, message: 'root user directory (/root/)' },
		{ pattern: /^\/var\//, message: 'system variable directory (/var/)' },
	];

	for (const { pattern, message } of dangerousPathPatterns) {
		if (pattern.test(dirPath)) {
			return {
				error: `SECURITY WARNING: The directory operation targets ${message} at "${dirPath}". Creating directories in this location could affect system security or stability. Please verify this is intentional and consider if you meant to work within your project workspace instead.`
			};
		}
	}

	return null;
}
