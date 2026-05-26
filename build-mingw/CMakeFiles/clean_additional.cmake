# Additional clean files
cmake_minimum_required(VERSION 3.16)

if("${CONFIG}" STREQUAL "" OR "${CONFIG}" STREQUAL "Release")
  file(REMOVE_RECURSE
  "CMakeFiles\\CoffModuleViewer_autogen.dir\\AutogenUsed.txt"
  "CMakeFiles\\CoffModuleViewer_autogen.dir\\ParseCache.txt"
  "CoffModuleViewer_autogen"
  )
endif()
