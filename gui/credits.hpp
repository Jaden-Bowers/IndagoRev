#pragma once

#include "imgui.h"

inline void DrawProjectCredits() {
  ImGui::TextUnformatted("An RCOS Project");
  ImGui::Separator();
  ImGui::TextLinkOpenURL("Jaden Bowers", "https://github.com/Jaden-Bowers");
  ImGui::TextLinkOpenURL("Riley Beckett", "https://github.com/NAHTAIV3L");
  ImGui::TextLinkOpenURL("Paul Biernat", "https://github.com/paul-m-b");
  ImGui::TextLinkOpenURL("Alex Santos", "https://github.com/halo-AS");
}
