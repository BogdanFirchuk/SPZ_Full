cmake_minimum_required(VERSION 3.20)

project(CoffModuleViewer VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Qt6 REQUIRED COMPONENTS Widgets)

qt_standard_project_setup()

qt_add_executable(CoffModuleViewer
    src/main.cpp
    src/core/BinaryReader.cpp
    src/core/BinaryReader.h
    src/core/CoffParser.cpp
    src/core/CoffParser.h
    src/core/CoffStructures.h
    src/core/ParsedModule.h
    src/core/PeParser.cpp
    src/core/PeParser.h
    src/core/ReportExporter.cpp
    src/core/ReportExporter.h
    src/core/SectionAnalyzer.cpp
    src/core/SectionAnalyzer.h
    src/core/ValidationResult.h
    src/core/ValidationMessage.h
    src/gui/HexViewWidget.cpp
    src/gui/HexViewWidget.h
    src/gui/MainWindow.cpp
    src/gui/MainWindow.h
    src/gui/SectionMapWidget.cpp
    src/gui/SectionMapWidget.h
    resources/app.qrc
)

target_include_directories(CoffModuleViewer PRIVATE src)
target_link_libraries(CoffModuleViewer PRIVATE Qt6::Widgets)

if (MSVC)
    target_compile_options(CoffModuleViewer PRIVATE /W4 /permissive-)
else()
    target_compile_options(CoffModuleViewer PRIVATE -Wall -Wextra -pedantic)
endif()

set_target_properties(CoffModuleViewer PROPERTIES
    WIN32_EXECUTABLE TRUE
)
