# COFF Module Viewer

Portable Windows utility with a Qt 6 Widgets GUI for inspecting COFF object files, COFF library members and PE32/PE32+ executable images.

## Features

- Opens `.obj`, `.lib`, `.exe`, `.dll`, `.sys` and arbitrary files for validation.
- Detects COFF object files, PE32, PE32+ and unsupported/corrupted files.
- Parses PE data without third-party PE/COFF parsers.
- Shows:
  - summary dashboard for the opened module;
  - DOS Header presence and PE signature location;
  - COFF File Header;
  - Optional Header;
  - Data Directories;
  - Section Headers;
  - compact section table with decoded purpose and flags;
  - visual raw-file section map;
  - selected section details;
  - Import Table symbols;
  - Export Table symbols;
  - decoded section flags: `CODE`, `INIT_DATA`, `UNINIT_DATA`, `READ`, `WRITE`, `EXECUTE`;
  - decoded COFF File Header characteristics;
  - section raw bytes in hex + ASCII view;
  - validation warnings and errors.
- Exports reports to TXT and JSON.

## Project Structure

```text
CoffModuleViewer/
  CMakeLists.txt
  README.md
  src/
    main.cpp
    gui/
      MainWindow.h
      MainWindow.cpp
      HexViewWidget.h
      HexViewWidget.cpp
    core/
      BinaryReader.h
      BinaryReader.cpp
      CoffStructures.h
      CoffParser.h
      CoffParser.cpp
      PeParser.h
      PeParser.cpp
      SectionAnalyzer.h
      SectionAnalyzer.cpp
      ReportExporter.h
      ReportExporter.cpp
      ParsedModule.h
      ValidationMessage.h
  resources/
    app.qrc
  portable/
    README_PORTABLE.txt
```

## Build in Qt Creator

1. Install Qt 6 with the MSVC kit, for example Qt 6.6+ for MSVC 2022 64-bit.
2. Open `CMakeLists.txt` in Qt Creator.
3. Select a Qt 6 Desktop kit.
4. Configure the project.
5. Choose `Release`.
6. Press Build, then Run.

## Build from Command Line

Open a Developer PowerShell or `x64 Native Tools Command Prompt for VS`, then run:

```powershell
cmake -S . -B build -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="C:\Qt\6.6.0\msvc2019_64"
cmake --build build --config Release
```

For Ninja:

```powershell
cmake -S . -B build -G "Ninja" -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="C:\Qt\6.6.0\msvc2019_64"
cmake --build build --config Release
```

Change `CMAKE_PREFIX_PATH` to your actual Qt installation folder.

## Portable Build with windeployqt

After a Release build:

```powershell
New-Item -ItemType Directory -Force portable
Copy-Item build\CoffModuleViewer.exe portable\
windeployqt --release --dir portable portable\CoffModuleViewer.exe
```

If your generator places the executable in `build\Release`, use:

```powershell
Copy-Item build\Release\CoffModuleViewer.exe portable\
windeployqt --release --dir portable portable\CoffModuleViewer.exe
```

Run:

```powershell
portable\CoffModuleViewer.exe
```

The `portable` folder should contain `CoffModuleViewer.exe`, Qt DLL files and plugin folders such as `platforms\qwindows.dll`.

## Test Files

- Any Windows executable, for example `C:\Windows\System32\notepad.exe`.
- Any DLL, for example `C:\Windows\System32\kernel32.dll`.
- A generated object file:

```powershell
cl /c /EHsc test.cpp
```

Then open `test.obj`.

For `.lib`, the program detects COFF archives and displays the first valid COFF object member it can find.
