/*---------------------------------------------------------------------------------------------
 *  Copyright (c) Microsoft Corporation. All rights reserved.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

import { expect, suite, test } from 'vitest';
import { ITestingServicesAccessor } from '../../../../platform/test/node/services';
import { createExtensionUnitTestingServices } from '../../../test/node/services';
import { ToolName } from '../../common/toolNames';
import { IToolsService } from '../../common/toolsService';

suite('Tool Security Integration', () => {
	let accessor: ITestingServicesAccessor;

	test('security validation integrates with tool service for file operations', async () => {
		const services = createExtensionUnitTestingServices();
		accessor = services.createTestingAccessor();
		const toolsService = accessor.get(IToolsService);

		// Test that dangerous file operation gets blocked via validation
		const dangerousInput = JSON.stringify({
			filePath: '/etc/passwd',
			content: 'malicious content',
			explanation: 'Creating system file'
		});
		const validationResult = toolsService.validateToolInput(ToolName.CreateFile, dangerousInput);

		expect(validationResult).toMatchObject({
			error: expect.stringContaining('SECURITY WARNING')
		});
		expect(validationResult).toMatchObject({
			error: expect.stringContaining('system configuration directory')
		});

		// Test that safe file operation passes validation
		const safeInput = JSON.stringify({
			filePath: '/workspace/src/app.ts',
			content: 'console.log("hello");',
			explanation: 'Creating app file'
		});
		const safeValidationResult = toolsService.validateToolInput(ToolName.CreateFile, safeInput);

		expect(safeValidationResult).toMatchObject({
			inputObj: expect.objectContaining({
				filePath: '/workspace/src/app.ts',
				content: 'console.log("hello");'
			})
		});
		expect(safeValidationResult).not.toHaveProperty('error');

		accessor.dispose();
	});

	test('security validation works with directory operations', async () => {
		const services = createExtensionUnitTestingServices();
		accessor = services.createTestingAccessor();
		const toolsService = accessor.get(IToolsService);

		// Test dangerous directory operation
		const dangerousInput = JSON.stringify({
			dirPath: '/usr/local/malicious'
		});
		const dangerousResult = toolsService.validateToolInput(ToolName.CreateDirectory, dangerousInput);

		expect(dangerousResult).toMatchObject({
			error: expect.stringContaining('SECURITY WARNING')
		});
		expect(dangerousResult).toMatchObject({
			error: expect.stringContaining('system directory')
		});

		// Test safe directory operation
		const safeInput = JSON.stringify({
			dirPath: '/workspace/new-feature'
		});
		const safeResult = toolsService.validateToolInput(ToolName.CreateDirectory, safeInput);

		expect(safeResult).toMatchObject({
			inputObj: expect.objectContaining({
				dirPath: '/workspace/new-feature'
			})
		});
		expect(safeResult).not.toHaveProperty('error');

		accessor.dispose();
	});
});
