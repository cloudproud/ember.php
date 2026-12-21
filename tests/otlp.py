"""Decodes the SDK's Submission.traces for runner.php with the protobuf runtime and the vendored OTLP protos (/proto,
compiled here by protoc), so a hand-encoding mistake fails: one base64 ExportTraceServiceRequest per input line, one
JSON object per output line (proto field names; trace, span and parent span ids as lowercase hex). Runs in the
Dockerfile's `test` stage (Debian's protobuf-compiler and python3-protobuf)."""

import base64
import json
import subprocess
import sys
import tempfile

out = tempfile.mkdtemp()
subprocess.run(['protoc', '-I/proto', '--python_out=' + out, 'opentelemetry/proto/common/v1/common.proto',
                'opentelemetry/proto/resource/v1/resource.proto', 'opentelemetry/proto/trace/v1/trace.proto',
                'opentelemetry/proto/collector/trace/v1/trace_service.proto'], check=True)
sys.path.insert(0, out)

from google.protobuf import json_format  # noqa: E402
from opentelemetry.proto.collector.trace.v1 import trace_service_pb2  # noqa: E402

IDS = ('trace_id', 'span_id', 'parent_span_id')


def hex_ids(v):
    if isinstance(v, list):
        return [hex_ids(x) for x in v]
    if isinstance(v, dict):
        return {k: base64.b64decode(x).hex() if k in IDS else hex_ids(x) for k, x in v.items()}
    return v


for line in sys.stdin:
    if not line.strip():
        continue
    request = trace_service_pb2.ExportTraceServiceRequest()
    data = base64.b64decode(line.strip())
    request.ParseFromString(data)
    # the SDK writes fields in number order and no defaults, as protobuf does: other bytes are a mistake
    if request.SerializeToString() != data:
        sys.exit('not the canonical encoding of what it decodes to: ' + line)
    print(json.dumps(hex_ids(json_format.MessageToDict(request, preserving_proto_field_name=True))))
