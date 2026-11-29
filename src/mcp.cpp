#include "indago/service.hpp"
#include <algorithm>
#include <iostream>
#include <limits>
namespace indago {
namespace {
using Json = nlohmann::json;
constexpr auto version = "2025-06-18";
Json tool(const char *name, const char *description, bool paged = false,
          bool record = false) {
  Json schema = {{"type", "object"},
                 {"properties", Json::object()},
                 {"additionalProperties", false}};
  if (paged) {
    schema["properties"]["offset"] = {
        {"type", "integer"}, {"minimum", 0}, {"maximum", 2147483647}};
    schema["properties"]["limit"] = {
        {"type", "integer"}, {"minimum", 1}, {"maximum", 100}};
  }
  if (record) {
    schema["properties"]["id"] = {
        {"type", "string"}, {"minLength", 1}, {"maxLength", 256}};
    schema["required"] = {"id"};
  }
  return {{"name", name},
          {"description", description},
          {"inputSchema", schema},
          {"annotations", {{"readOnlyHint", true}}}};
}
const Json tools = Json::array(
    {tool("get_capabilities",
          "List static analysis capabilities of this executable."),
     tool("list_functions", "Page through functions recorded for this project.",
          true),
     tool("list_evidence", "Page through this project's evidence summaries.",
          true),
     tool("get_evidence", "Read one integrity-checked evidence record by ID.",
          false, true)});
Json error(const Json &id, int code, const std::string &message) {
  return {{"jsonrpc", "2.0"},
          {"id", id},
          {"error", {{"code", code}, {"message", message}}}};
}
Json content(std::string text, bool failed = false) {
  return {
      {"content", Json::array({{{"type", "text"}, {"text", std::move(text)}}})},
      {"isError", failed}};
}
Json call(ProjectStore &store, const std::string &project, const Json &params) {
  const auto name = params.at("name").get<std::string>();
  const auto args = params.value("arguments", Json::object());
  const auto spec =
      std::find_if(tools.begin(), tools.end(),
                   [&](const auto &t) { return t["name"] == name; });
  if (spec == tools.end() || !args.is_object())
    throw std::invalid_argument("Unknown tool or invalid arguments");
  const auto &props = (*spec)["inputSchema"]["properties"];
  for (const auto &[key, value] : args.items()) {
    if (!props.contains(key))
      throw std::invalid_argument("Unexpected argument: " + key);
    if (key == "id") {
      if (!value.is_string() || value.get_ref<const std::string &>().empty() ||
          value.get_ref<const std::string &>().size() > 256)
        throw std::invalid_argument("Invalid evidence ID");
    } else if (!value.is_number_integer() || value < props[key]["minimum"] ||
               value > props[key]["maximum"])
      throw std::invalid_argument("Invalid page range");
  }
  if (name == "get_evidence" && !args.contains("id"))
    throw std::invalid_argument("Missing evidence ID");
  try {
    Json result;
    if (name == "get_capabilities")
      result = StaticService::capabilities();
    else if (name == "get_evidence")
      result = store.evidence(project, args.at("id").get<std::string>(), 0, 1);
    else if (name == "list_evidence")
      result = store.evidence(project, "", args.value("offset", 0),
                              args.value("limit", 25));
    else
      result = store.functions(project, "", args.value("offset", 0),
                               args.value("limit", 25));
    return content(result.dump());
  } catch (const std::exception &e) {
    return content(e.what(), true);
  }
}
} // namespace
int mcp_stdio(const fs::path &workspace, const std::string &project) {
  if (project.empty() ||
      !fs::is_regular_file(workspace / "indago-native.sqlite3"))
    throw std::runtime_error("MCP requires an existing workspace and project");
  ProjectStore store(workspace);
  store.functions(project, "", 0, 1);
  bool initialized = false;
  // Fixed-size transport buffer prevents an unterminated request growing
  // without bound.
  std::vector<char> line(65536);
  while (true) {
    Json reply, id = nullptr;
    if (!std::cin.getline(line.data(), line.size())) {
      if (std::cin.eof() || std::cin.bad())
        break;
      std::cin.clear();
      std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
      reply = error(nullptr, -32600, "Request exceeds 64 KiB");
    } else
      try {
        auto r = Json::parse(line.data());
        if (!r.is_object() || r.value("jsonrpc", "") != "2.0" ||
            !r.contains("method") || !r["method"].is_string())
          throw std::invalid_argument("Invalid JSON-RPC request");
        if (!r.contains("id"))
          continue;
        id = r["id"];
        if (!id.is_string() && !id.is_number_integer()) {
          id = nullptr;
          throw std::invalid_argument("Invalid request ID");
        }
        auto method = r["method"].get<std::string>();
        Json result = Json::object();
        if (method == "initialize") {
          if (!r.at("params").at("protocolVersion").is_string())
            throw std::invalid_argument("Invalid initialization");
          result = {{"protocolVersion", version},
                    {"capabilities", {{"tools", Json::object()}}},
                    {"serverInfo",
                     {{"name", "IndagoRev"}, {"version", INDAGO_VERSION}}}};
          initialized = true;
        } else if (method == "ping") {
        } else if (!initialized)
          reply = error(id, -32002, "Initialize first");
        else if (method == "tools/list")
          result = {{"tools", tools}};
        else if (method == "tools/call") {
          try {
            result = call(store, project, r.at("params"));
          } catch (const std::exception &e) {
            reply = error(id, -32602, e.what());
          }
        } else
          reply = error(id, -32601, "Method not found");
        if (reply.is_null())
          reply = {{"jsonrpc", "2.0"}, {"id", id}, {"result", result}};
      } catch (const Json::parse_error &) {
        reply = error(nullptr, -32700, "Invalid JSON");
      } catch (const std::exception &e) {
        reply = error(id, -32600, e.what());
      }
    std::cout << reply.dump() << std::endl;
  }
  return 0;
}
} // namespace indago
