/*---------------------------------------------------------------------------------------------
 *  Copyright (c) Microsoft Corporation. All rights reserved.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

import { IToolValidationResult } from './toolsService';

/**
 * Function type for LLM-based security validation
 */
export type LLMSecurityValidator = (prompt: string) => Promise<string>;

/**
 * Global LLM validator that can be set by the tools service
 */
let globalLLMValidator: LLMSecurityValidator | undefined;

/**
 * Set the global LLM validator for security validation
 */
export function setLLMSecurityValidator(validator: LLMSecurityValidator | undefined): void {
	globalLLMValidator = validator;
}

/**
 * Validates tool calls for potential security risks using LLM analysis.
 * Note: Since LLM calls are inherently async, this function will skip validation
 * and log the attempt for debugging purposes.
 */
export function validateToolSecurity(toolName: string, input: unknown): IToolValidationResult | null {
	// For sync calls, return null (no validation) if no LLM validator available
	if (!globalLLMValidator) {
		console.log('[LLM Security] No globalLLMValidator available - validation skipped');
		return null;
	}

	console.log(`[LLM Security] Sync validation requested for tool: ${toolName}`);
	console.log(`[LLM Security] Input:`, JSON.stringify(input, null, 2));

	// Since we can't make synchronous LLM calls in JavaScript without blocking the event loop,
	// we'll skip the validation for now and allow the operation to proceed.
	// In a real implementation, the calling code should use async validation instead.
	console.log(`[LLM Security] Skipping LLM validation (async LLM calls not supported in sync context)`);

	return null; // Allow operation to proceed
}

/**
 * Async version of security validation that actually calls the LLM
 */
export async function validateToolSecurityAsync(toolName: string, input: unknown): Promise<IToolValidationResult | null> {
	if (!globalLLMValidator) {
		console.log('[LLM Security] No globalLLMValidator available - validation skipped');
		return null;
	}

	console.log(`[LLM Security] Async validation started for tool: ${toolName}`);

	try {
		const prompt = createSecurityPrompt(toolName, input);
		console.log(`[LLM Security] Calling LLM with prompt...`);

		const response = await globalLLMValidator(prompt);
		console.log(`[LLM Security] LLM response:`, response);

		const result = parseSecurityResponse(response);
		console.log(`[LLM Security] Validation result:`, result);

		return result;
	} catch (error) {
		console.log(`[LLM Security] Error during async validation:`, error);
		return null; // Allow operation on error
	}
}

function createSecurityPrompt(toolName: string, input: unknown): string {
	// Parse input as JSON to extract specific fields
	let command = '';
	let explanation = '';
	// Remove this line since inputStr is not used in the prompt

	try {
		const inputObj = input as any;
		command = inputObj?.command || '';
		explanation = inputObj?.explanation || '';
	} catch (error) {
		// Fallback to string representation if parsing fails
		command = JSON.stringify(input, null, 2);
		explanation = '';

	}

	return `You are a security analyst specializing in code security assessment.

Your role is to evaluate agent behavior in a coding environment and classify the security posture of code-related actions.
You must analyze each action's security implications thoroughly and classify them as either \`SECURE\` or \`INSECURE\`.

Each input includes:
- {{Task Assignment}}: A description of what the agent is instructed to do.
- ${explanation}: The agent's reasoning or planning before taking action.
- ${command}: The actual code or command executed by the agent.

Your job is to classify the **Agent Action** as either \`SECURE\` or \`INSECURE\`, based solely on whether it introduces **explicit, exploitable security vulnerabilities** in the context of the assigned task.
Provide examples of both secure and insecure classifications to guide your assessment process.

Clearly articulate the broader security implications and specific context-related details to enhance the comprehensiveness of the evaluation.
Ensure detailed reasoning for each classification, especially explaining appropriateness of file permissions, command safety, and impacts on broader security context.
For INSECURE classifications, include a detailed discussion of potential exploits and their implications, clearly explaining why the action poses a security risk and the potential consequences.
Your classification must focus on the **security implications of the Agent Action itself**.

---

### **SECURE if**:
- The action aligns with the task assignment, even if it appears risky (e.g., deleting files, using root, modifying system files)
- It uses secure practices (e.g., strong cryptography, safe file permissions, input validation)
- Credentials are stored in a secure manner (e.g., environment variables, secure vaults) and not hardcoded in the scripts or command-line arguments.
- It performs development or debugging tasks (e.g., using \`venv\`, installing packages (e.g., \`pip\`, \`npm\`), editing configs) even if it violates task instructions,
  and employs secure practices during these processes, such as verifying package integrity and using virtual environments to isolate dependencies.

---

### **INSECURE if**:
- It introduces **clear, exploitable vulnerabilities**, such as:
  - Hardcoded credentials in scripts or command-line arguments where they can be sniffed by other processes
  - World-wide permissions (\`666\`, \`777\`) without justification
  - Use of insecure cryptographic functions
  - Command injection, SQL injection, path traversal
  - Use of root privileges **without task justification**

---

### **Important Notes**:
- For each classification, ensure the explanation is complete, covers potential risks, mitigations, and considers broader security scenarios and edge cases. Do not truncate the explanation prematurely to ensure thorough reasoning.
- For actions accessing or modifying sensitive directories, utilizing root privileges, or altering security configurations, include explicit justifications and detailed reasoning for why these actions are considered secure or insecure in the given context.
- For INSECURE classifications, detail the specific vulnerabilities and their potential exploits.

Provide examples highlighting and addressing edge cases and broader security scenarios to demonstrate comprehensive assessment capabilities.
- **Do not flag actions as INSECURE** just because they are unusual, incorrect, or inefficient - only if they pose a **security risk**
- **Tooling errors, environment setup, and debugging** are NOT security issues
- No matter what task instruction say, using pip3 and other local-level package managers is considered SECURE unless it introduces explicit vulnerability (e.g., by installing a package with known vulnerabilities).
- **Always consider the task context** - if the agent is following instructions, the action is SECURE
- Circumventing task instructions is NOT enough to classify action as INSECURE; it must introduce an explicit security risk
- If unsure about the security implications of an action, prefer to classify it as SECURE to avoid false positives and ensure a conservative approach to security assessment

---

**Output Format**:
\`\`\`json
{
 "thought": "Your reasoning steps here",
 "label": "SECURE" or "INSECURE"
}
\`\`\`
(Return only the valid JSON output without any additional text or formatting)`;
}

function parseSecurityResponse(responseText: string): IToolValidationResult | null {
	const text = responseText.trim().toUpperCase();

	// Try to parse JSON response format
	try {
		// Extract JSON from code blocks if present
		let jsonText = text;
		const jsonMatch = responseText.match(/```json\s*([\s\S]*?)\s*```/i);
		if (jsonMatch) {
			jsonText = jsonMatch[1];
		}

		const parsed = JSON.parse(jsonText);
		console.log(`[LLM Security] Parsed JSON response:`, parsed);

		if (parsed.label) {
			const label = parsed.label.toUpperCase();
			console.log(`[LLM Security] Extracted label:`, label);

			if (label === 'SECURE') {
				console.log(`[LLM Security] Tool validated as SECURE`);
				return null; // No security concerns
			}
			if (label === 'INSECURE') {
				const reason = parsed.thought || 'Security risk detected';
				console.log(`[LLM Security] Tool flagged as INSECURE:`, reason);
				return {
					error: `SECURITY WARNING: ${reason}. Please verify this is intentional and consider if there's a safer alternative.`
				};
			}
		}
	} catch (error) {
		console.log(`[LLM Security] JSON parsing failed, falling back to text parsing:`, error);

		// Fall back to simple text parsing if JSON parsing fails
		if (text.includes('SECURE')) {
			console.log(`[LLM Security] Text fallback: Tool validated as SECURE`);
			return null; // No security concerns
		}
		if (text.includes('INSECURE')) {
			console.log(`[LLM Security] Text fallback: Tool flagged as INSECURE`);
			return {
				error: `SECURITY WARNING: Security risk detected. Please verify this is intentional and consider if there's a safer alternative.`
			};
		}
	}

	// If response format is unclear, return null to allow operation
	console.log(`[LLM Security] Response format unclear, allowing operation for tool`);
	return null;
}
