#pragma once
#include <cstdint>
#include <vector>

// Decodes the avatar PNG embedded in the exe (RCDATA) into RGBA pixels (WIC).
// The calling thread must have COM initialized.
bool LoadAvatarRGBA(std::vector<uint8_t>& rgba, int& width, int& height);
