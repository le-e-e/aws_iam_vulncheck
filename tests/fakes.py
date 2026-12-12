"""오프라인 가짜 AWS.

실제 AWS 를 부르지 않는다. 대신 호출 파라미터를 botocore 서비스 모델로 검증해
존재하지 않는 파라미터 이름이나 빠진 필수 파라미터를 잡는다.
"""
import itertools
from datetime import datetime, timezone

import boto3
import botocore.session
from botocore.exceptions import ClientError

_session = botocore.session.get_session()
_counter = itertools.count(1)


def _validate(service, op_name, params):
    model = _session.get_service_model(service)
    op = model.operation_model(op_name)
    shape = op.input_shape
    if shape is None:
        assert not params, "%s.%s 는 파라미터가 없다" % (service, op_name)
        return
    unknown = set(params) - set(shape.members)
    assert not unknown, "%s.%s 알 수 없는 파라미터 %s" % (service, op_name, unknown)
    missing = set(shape.required_members) - set(params)
    assert not missing, "%s.%s 필수 파라미터 누락 %s" % (service, op_name, missing)


def client_error(code, message="", op="Op"):
    return ClientError({"Error": {"Code": code, "Message": message},
                        "ResponseMetadata": {"RequestId": "err-%d" % next(_counter), "HTTPStatusCode": 400}}, op)


class FakeClient:
    def __init__(self, aws, service, region):
        self._aws, self._service, self._region = aws, service, region
        real = boto3.client(service, region_name=region, aws_access_key_id="x", aws_secret_access_key="x")
        self._map = real.meta.method_to_api_mapping

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        api = self._map[name]

        def call(**params):
            _validate(self._service, api, params)
            self._aws.calls.append((self._service, name, self._region, params))
            handler = self._aws.handlers.get((self._service, name))
            if handler is None:
                raise client_error("AccessDenied", "no handler for %s.%s" % (self._service, name), api)
            resp = handler(region=self._region, **params)
            resp = dict(resp)
            resp["ResponseMetadata"] = {"RequestId": "req-%04d" % next(_counter), "HTTPStatusCode": 200}
            return resp
        return call


class FakeAWS:
    def __init__(self):
        self.handlers = {}
        self.calls = []

    def on(self, service, op, fn):
        self.handlers[(service, op)] = fn

    def factory(self, service, region):
        return FakeClient(self, service, region)


def dt(s):
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
