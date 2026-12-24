"""Regresión de alcance/RoE del MVP, sin escaneos ni base de datos."""
import json
import unittest
from datetime import datetime, timezone, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from starlette.requests import Request
from routers.roe import build_readiness_status, build_tool_policy
from routers.tools import enforce_engagement_policy, run_zap, ZapRequest


def valid_roe():
    today = datetime.now(timezone.utc).date()
    return dict(start_date=today - timedelta(days=1), end_date=today + timedelta(days=1),
                authorization_letter='Autorización de laboratorio', testing_hours='00:00-23:59',
                methodology='PTES', signed_by='Responsable', max_request_rate=10)


class MVPPolicyTests(unittest.TestCase):
    def test_policy_matrix(self):
        roe = valid_roe()
        cases = [
            ('valid', roe, 'https://example.test', True),
            ('missing RoE', None, 'https://example.test', False),
            ('outside scope', roe, 'https://other.test', False),
            ('missing target', roe, '', False),
            ('host containing scope', roe, 'https://example.test.evil.test', False),
            ('scope in path', roe, 'https://other.test/example.test', False),
            ('scope in userinfo', roe, 'https://example.test@other.test', False),
            ('excluded host', {**roe, 'excluded_ips': 'example.test'}, 'https://example.test', False),
            ('excluded path', {**roe, 'excluded_paths': '/admin'}, 'https://example.test/admin', False),
            ('missing methodology', {**roe, 'methodology': None}, 'https://example.test', False),
            ('missing signer', {**roe, 'signed_by': None}, 'https://example.test', False),
            ('missing hours', {**roe, 'testing_hours': None}, 'https://example.test', False),
            ('missing rate', {**roe, 'max_request_rate': None}, 'https://example.test', False),
            ('malformed hours', {**roe, 'testing_hours': 'invalid'}, 'https://example.test', False),
            ('invalid hour', {**roe, 'testing_hours': '00:00-25:00'}, 'https://example.test', False),
            ('invalid minute', {**roe, 'testing_hours': '00:00-23:99'}, 'https://example.test', False),
            ('missing authorization', {**roe, 'authorization_letter': None}, 'https://example.test', False),
            ('expired dates', {**roe, 'start_date': '2000-01-01', 'end_date': '2000-01-02'}, 'https://example.test', False),
            ('future dates', {**roe, 'start_date': '2099-01-01', 'end_date': '2099-01-02'}, 'https://example.test', False),
            ('invalid dates', {**roe, 'start_date': 'invalid'}, 'https://example.test', False),
        ]
        for tool in ('nmap', 'nuclei', 'zap'):
            for name, engagement, target, expected in cases:
                with self.subTest(tool=tool, case=name):
                    result = build_tool_policy(tool, build_readiness_status(engagement, 'example.test'), engagement, 'example.test', target)
                    self.assertEqual(result['allowed'], expected)

    def test_outside_hours(self):
        roe = {**valid_roe(), 'testing_hours': '01:00-02:00'}
        with patch('routers.roe.datetime') as clock:
            clock.now.return_value = datetime.now(timezone.utc).replace(hour=12, minute=0)
            for tool in ('nmap', 'nuclei', 'zap'):
                result = build_tool_policy(tool, build_readiness_status(roe, 'example.test'), roe, 'example.test', 'example.test')
                self.assertFalse(result['allowed'])


class MVPGuardTests(unittest.IsolatedAsyncioTestCase):
    async def guard(self, tool, body_target, header_target, project=True):
        headers = [(b'x-auditfabric-target', header_target.encode())]
        if project:
            headers.append((b'x-auditfabric-project', b'project-id'))
        async def receive():
            return {'type': 'http.request', 'body': json.dumps({'target': body_target}).encode()}
        request = Request({'type': 'http', 'method': 'POST', 'path': '/api/tools/' + tool,
                           'headers': headers, 'query_string': b''}, receive)
        result = SimpleNamespace(mappings=lambda: SimpleNamespace(first=lambda: valid_roe()))
        db = SimpleNamespace(execute=AsyncMock(return_value=result))
        with patch('routers.tools.get_project_for_user', AsyncMock(return_value=SimpleNamespace(scope='example.test'))):
            await enforce_engagement_policy(request, db, SimpleNamespace(id='user-id'))

    async def test_body_target_controls_scope(self):
        for tool in ('nmap', 'nuclei', 'zap'):
            with self.subTest(tool=tool):
                with self.assertRaises(HTTPException) as rejected:
                    await self.guard(tool, 'other.test', 'example.test')
                self.assertEqual(rejected.exception.status_code, 403)
                await self.guard(tool, 'example.test', 'other.test')

    async def test_smb_payload_overrides_spoofed_header(self):
        # El target SMB del payload debe prevalecer sobre cualquier cabecera de la UI.
        with self.assertRaises(HTTPException) as rejected:
            await self.guard('enum4linux', 'other.test', 'example.test')
        self.assertEqual(rejected.exception.status_code, 403)
        await self.guard('enum4linux', 'example.test', 'other.test')

    async def test_multiple_http_targets_validate_every_entry(self):
        headers = [
            (b'x-auditfabric-target', b'example.test'),
            (b'x-auditfabric-project', b'project-id'),
        ]
        async def receive():
            return {
                'type': 'http.request',
                'body': json.dumps({'targets': ['example.test', 'other.test']}).encode(),
            }
        request = Request({
            'type': 'http', 'method': 'POST', 'path': '/api/tools/httpx',
            'headers': headers, 'query_string': b'',
        }, receive)
        row = SimpleNamespace(mappings=lambda: SimpleNamespace(first=lambda: valid_roe()))
        db = SimpleNamespace(execute=AsyncMock(return_value=row))
        with patch('routers.tools.get_project_for_user', AsyncMock(return_value=SimpleNamespace(scope='example.test'))):
            with self.assertRaises(HTTPException) as rejected:
                await enforce_engagement_policy(request, db, SimpleNamespace(id='user-id'))
        self.assertEqual(rejected.exception.status_code, 403)

    async def test_missing_project(self):
        for tool in ('nmap', 'nuclei', 'zap'):
            with self.assertRaises(HTTPException) as rejected:
                await self.guard(tool, 'example.test', 'example.test', project=False)
            self.assertEqual(rejected.exception.status_code, 403)


class ZapReportTests(unittest.IsolatedAsyncioTestCase):
    async def test_invalid_or_failed_report_is_not_success(self):
        for result in ({'status': 'ok'}, {'status': 'timeout'}, {'status': 'error'}):
            with self.subTest(result=result), patch('routers.tools.tool_available', return_value=True), patch('routers.tools.run_tool', AsyncMock(return_value=result)):
                response = await run_zap(ZapRequest(target='https://example.test'), SimpleNamespace())
                self.assertNotEqual(response['status'], 'ok')

    async def test_valid_empty_report(self):
        async def write_report(cmd, **kwargs):
            with open(cmd[cmd.index('-quickout') + 1], 'w') as report:
                json.dump({'site': [{'alerts': []}]}, report)
            return {'status': 'ok'}
        with patch('routers.tools.tool_available', return_value=True), patch('routers.tools.run_tool', side_effect=write_report):
            response = await run_zap(ZapRequest(target='https://example.test'), SimpleNamespace())
            self.assertEqual(response['status'], 'ok')
            self.assertEqual(response['total_alerts'], 0)


if __name__ == '__main__':
    unittest.main()
