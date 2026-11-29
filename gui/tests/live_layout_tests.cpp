#include "../main.cpp"
#include <iostream>

// Exercise the same App::render and ImGui controls as the Windows executable.
int main() {
  ImGui::CreateContext();
  auto &io = ImGui::GetIO();
  io.IniFilename = nullptr;
  io.DisplaySize = ImVec2(1500, 950);
  io.ConfigFlags |= ImGuiConfigFlags_DockingEnable;
  unsigned char *pixels;
  int width, height;
  io.Fonts->GetTexDataAsRGBA32(&pixels, &width, &height);
  App app;
  app.binary = true;
  app.address = "0x401000";
  app.functions = json::array({{{"entry", app.address}, {"name", "sample"}}});
  auto frame = [&] {
    ImGui::NewFrame();
    app.render();
    ImGui::Render();
  };
  frame();
  frame();
  for (bool compare : {true, false}) {
    auto *project = ImGui::FindWindowByName("Project");
    ImGui::ActivateItemByID(project->GetID(compare ? "Compare side by side" : "Stacked layout"));
    frame();
    frame();
    frame();
    auto *code = ImGui::FindWindowByName("Decompiler / Source")->DockNode;
    auto *assembly = ImGui::FindWindowByName("Disassembler")->DockNode;
    if (!code || !assembly || !code->ParentNode || code->ParentNode != assembly->ParentNode ||
        code->ParentNode->SplitAxis != (compare ? ImGuiAxis_X : ImGuiAxis_Y) ||
        app.address != "0x401000") {
      std::cerr << "Live layout or selected function lost after switching layout\n";
      return 1;
    }
  }
  ImGui::DestroyContext();
}
