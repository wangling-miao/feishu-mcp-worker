"""Compile the public Feishu CLI metadata into MCP tool definitions."""
import argparse
import hashlib
import json
from pathlib import Path
import re

parser = argparse.ArgumentParser()
parser.add_argument("lark_cli", type=Path)
args = parser.parse_args()
root = Path(__file__).resolve().parent.parent

def schema(fields, allow_extra=False):
    result = {"type": "object", "properties": {}, "additionalProperties": allow_extra}
    required = []
    for name, field in sorted(fields.items()):
        kind = field.get("type", "")
        children = field.get("properties") or {}
        if kind == "object" and children:
            item = schema(children, True)
        elif kind in ("array", "repeated"):
            item = {"type": "array", "items": schema(children, True) if children else {}}
        elif kind in ("string", "integer", "number", "boolean", "object"):
            item = {"type": kind}
        elif kind in ("int", "int32", "int64", "uint64"):
            item = {"type": "integer"}
        elif kind in ("float", "double"):
            item = {"type": "number"}
        else:
            item = {}
        if field.get("description"):
            item["description"] = field["description"][:280]
        if field.get("enum"):
            item["enum"] = field["enum"]
        result["properties"][name] = item
        if field.get("required"):
            required.append(name)
    if required:
        result["required"] = required
    return result

def snake(value):
    return re.sub(r"[^a-z0-9]+", "_", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value).lower()).strip("_")

tools = {}
methods = set()

def add(name, description, method, path, scopes, all_scopes, identities, group, properties, read, multipart=()):
    if method + " " + path in methods:
        return
    methods.add(method + " " + path)
    if len(name) > 64 or name in tools:
        name = name[:55] + "_" + hashlib.sha256(path.encode()).hexdigest()[:8]
    properties["identity"] = {
        "type": "string", "enum": identities, "description": "调用身份。省略时优先使用已授权的用户身份。",
    }
    arguments = {
        "type": "object", "properties": properties, "additionalProperties": False,
        "required": [key for key, value in properties.items() if key == "path" or value.get("required")],
    }
    if not arguments["required"]:
        arguments.pop("required")
    tools[name] = {
        "name": name, "description": description, "method": method, "path": path, "scopes": scopes,
        "requiredScopes": all_scopes, "identities": identities, "group": group, "inputSchema": arguments,
        "read": read, "multipart": list(multipart),
    }

source = args.lark_cli / "internal/registry/catalog/services"
for service_file in sorted(source.glob("*.json")):
    service = json.loads(service_file.read_text())
    group = service["name"]
    for resource in service["resources"].values():
        for m in resource.get("methods", {}).values():
            path = service["servicePath"].rstrip("/") + "/" + m["path"].lstrip("/")
            method = m["httpMethod"]
            identities = [name for name in ("user", "tenant") if name in m["accessTokens"]]
            if not identities:
                continue
            params = m.get("parameters", {})
            body = m.get("requestBody", {})
            file_keys = [key for key, field in body.items() if field.get("type") == "file"]
            arguments = {}
            for source_key, target_key in (("path", "path"), ("query", "query")):
                fields = {key: field for key, field in params.items() if field.get("location") == source_key}
                if fields:
                    arguments[target_key] = schema(fields, False)
            if body:
                fields = dict(body)
                for key in file_keys:
                    fields[key] = {
                        "type": "object", "required": body[key].get("required", False),
                        "properties": {"filename": {"type": "string", "required": True},
                                       "base64": {"type": "string", "required": True}},
                    }
                arguments["data"] = schema(fields, True)
            name = "feishu_" + snake(group + "_" + m["id"])
            add(name, m["description"].split(" Identity:")[0][:320], method, path, m.get("scopes") or [],
                m.get("requiredScopes") or [], identities, group, arguments, m.get("risk") == "read", file_keys)

# Supplemental APIs published by the Feishu Open Platform and used in Lark CLI shortcuts.
base = "/open-apis/bitable/v1/apps"
docx = "/open-apis/docx/v1/documents"
supplement = [
    ("base_get", "获取多维表格应用", "GET", base + "/{app_token}", ["base:app:read", "bitable:app:readonly"]),
    ("base_create", "创建多维表格应用", "POST", base, ["base:app:create"]),
    ("base_tables_list", "列出数据表", "GET", base + "/{app_token}/tables", ["base:table:read", "bitable:app:readonly"]),
    ("base_tables_create", "创建数据表", "POST", base + "/{app_token}/tables", ["base:table:create"]),
    ("base_tables_update", "更新数据表", "PATCH", base + "/{app_token}/tables/{table_id}", ["base:table:update"]),
    ("base_tables_delete", "删除数据表", "DELETE", base + "/{app_token}/tables/{table_id}", ["base:table:delete"]),
    ("base_fields_list", "列出数据表字段", "GET", base + "/{app_token}/tables/{table_id}/fields", ["base:field:read", "bitable:app:readonly"]),
    ("base_fields_create", "创建数据表字段", "POST", base + "/{app_token}/tables/{table_id}/fields", ["base:field:create"]),
    ("base_fields_update", "更新数据表字段", "PUT", base + "/{app_token}/tables/{table_id}/fields/{field_id}", ["base:field:update"]),
    ("base_fields_delete", "删除数据表字段", "DELETE", base + "/{app_token}/tables/{table_id}/fields/{field_id}", ["base:field:delete"]),
    ("base_records_list", "列出数据表记录", "GET", base + "/{app_token}/tables/{table_id}/records", ["base:record:read", "bitable:app:readonly"]),
    ("base_records_search", "按条件或视图查询记录", "POST", base + "/{app_token}/tables/{table_id}/records/search", ["base:record:read", "bitable:app:readonly"]),
    ("base_records_get", "读取一条数据表记录", "GET", base + "/{app_token}/tables/{table_id}/records/{record_id}", ["base:record:read", "bitable:app:readonly"]),
    ("base_records_create", "创建数据表记录", "POST", base + "/{app_token}/tables/{table_id}/records", ["base:record:create"]),
    ("base_records_update", "更新数据表记录", "PUT", base + "/{app_token}/tables/{table_id}/records/{record_id}", ["base:record:update"]),
    ("base_records_delete", "删除数据表记录", "DELETE", base + "/{app_token}/tables/{table_id}/records/{record_id}", ["base:record:delete"]),
    ("base_records_batch_create", "批量创建数据表记录", "POST", base + "/{app_token}/tables/{table_id}/records/batch_create", ["base:record:create"]),
    ("base_records_batch_update", "批量更新数据表记录", "POST", base + "/{app_token}/tables/{table_id}/records/batch_update", ["base:record:update"]),
    ("base_records_batch_delete", "批量删除数据表记录", "POST", base + "/{app_token}/tables/{table_id}/records/batch_delete", ["base:record:delete"]),
    ("docx_create", "新建飞书文档", "POST", docx, ["docx:document:create", "docx:document"]),
    ("docx_get", "获取飞书文档元数据", "GET", docx + "/{document_id}", ["docx:document:readonly", "docx:document"]),
    ("docx_raw_content", "读取飞书文档纯文本", "GET", docx + "/{document_id}/raw_content", ["docx:document:readonly", "docx:document"]),
    ("docx_blocks_list", "列出飞书文档的所有块", "GET", docx + "/{document_id}/blocks", ["docx:document:readonly", "docx:document"]),
    ("docx_block_get", "读取飞书文档的指定块", "GET", docx + "/{document_id}/blocks/{block_id}", ["docx:document:readonly", "docx:document"]),
    ("docx_blocks_children_create", "在指定块中插入子块", "POST", docx + "/{document_id}/blocks/{block_id}/children", ["docx:document:write_only", "docx:document"]),
    ("docx_block_patch", "编辑飞书文档的指定块", "PATCH", docx + "/{document_id}/blocks/{block_id}", ["docx:document:write_only", "docx:document"]),
    ("drive_search", "按关键词搜索云文档", "POST", "/open-apis/search/v2/doc_wiki/search", ["search:docs:read"]),
]
for name, description, method, path, scopes in supplement:
    group = name.split("_")[0]
    if group == "base":
        scopes = [*scopes, "bitable:app"]
    keys = re.findall(r"\{([^}]+)\}", path)
    arguments = {"query": {"type": "object", "description": "飞书 API 查询参数"}}
    if keys:
        arguments["path"] = schema({key: {"type": "string", "required": True} for key in keys})
    if method in {"POST", "PUT", "PATCH"}:
        arguments["data"] = {"type": "object", "description": "飞书 API 请求体"}
        if group == "base" and name in {"base_records_create", "base_records_update"}:
            arguments["data"] = schema({"fields": {"type": "object", "required": True}}, True)
    identities = ["user"] if name == "drive_search" else ["user", "tenant"]
    add("feishu_" + name, description, method, path, scopes, [], identities, group, arguments,
        method == "GET" or name in {"base_records_search", "drive_search"})

output = root / "src/catalog.json"
output.write_text(json.dumps([tools[key] for key in sorted(tools)], ensure_ascii=False, separators=(",", ":")) + "\n")
(root / "LICENSE-LARK-CLI").write_text((args.lark_cli / "LICENSE").read_text())
print(f"{len(tools)} tools")
