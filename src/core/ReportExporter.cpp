#include "ReportExporter.h"

#include "SectionAnalyzer.h"

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTextStream>

namespace {
QString hex32(std::uint64_t value)
{
    return QString("0x%1").arg(value, 0, 16).toUpper();
}
}

bool ReportExporter::exportTxt(const ParsedModule& module, const QString& path, QString& errorText)
{
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        errorText = file.errorString();
        return false;
    }

    QTextStream out(&file);
    out << "COFF Module Viewer Report\n";
    out << "File: " << module.filePath << "\n";
    out << "Type: " << SectionAnalyzer::moduleTypeToString(static_cast<int>(module.type)) << "\n";
    out << "Size: " << module.fileSize << " bytes\n\n";
    out << "Validation: " << (module.hasErrors() ? "Errors found" : "OK") << "\n";
    out << "Imports: " << module.imports.size() << "\n";
    out << "Exports: " << module.exports.size() << "\n\n";

    out << "[COFF File Header]\n";
    out << "Machine: " << SectionAnalyzer::machineToString(module.coffHeader.machine) << "\n";
    out << "NumberOfSections: " << module.coffHeader.numberOfSections << "\n";
    out << "TimeDateStamp: " << hex32(module.coffHeader.timeDateStamp) << "\n";
    out << "PointerToSymbolTable: " << hex32(module.coffHeader.pointerToSymbolTable) << "\n";
    out << "NumberOfSymbols: " << module.coffHeader.numberOfSymbols << "\n";
    out << "SizeOfOptionalHeader: " << module.coffHeader.sizeOfOptionalHeader << "\n";
    out << "Characteristics: " << hex32(module.coffHeader.characteristics) << "\n\n";
    out << "Characteristics decoded: "
        << SectionAnalyzer::decodeCoffCharacteristics(module.coffHeader.characteristics).join(", ") << "\n\n";

    if (module.optionalHeader.present) {
        out << "[Optional Header]\n";
        out << "Magic: " << hex32(module.optionalHeader.magic) << "\n";
        out << "AddressOfEntryPoint: " << hex32(module.optionalHeader.addressOfEntryPoint) << "\n";
        out << "ImageBase: " << hex32(module.optionalHeader.imageBase) << "\n";
        out << "SectionAlignment: " << hex32(module.optionalHeader.sectionAlignment) << "\n";
        out << "FileAlignment: " << hex32(module.optionalHeader.fileAlignment) << "\n";
        out << "SizeOfImage: " << hex32(module.optionalHeader.sizeOfImage) << "\n";
        out << "SizeOfHeaders: " << hex32(module.optionalHeader.sizeOfHeaders) << "\n";
        out << "Subsystem: " << SectionAnalyzer::subsystemToString(module.optionalHeader.subsystem) << "\n";
        out << "NumberOfRvaAndSizes: " << module.optionalHeader.numberOfRvaAndSizes << "\n\n";
    }

    out << "[Sections]\n";
    for (const auto& section : module.sections) {
        out << section.name << " RVA=" << hex32(section.virtualAddress)
            << " Purpose=" << SectionAnalyzer::sectionPurpose(section.characteristics, section.name)
            << " RawOffset=" << hex32(section.pointerToRawData)
            << " RawSize=" << hex32(section.sizeOfRawData)
            << " Flags=" << SectionAnalyzer::decodeCharacteristics(section.characteristics).join(", ") << "\n";
    }

    out << "\n[Data Directories]\n";
    for (const auto& dir : module.dataDirectories) {
        out << dir.name << ": " << (dir.virtualAddress == 0 || dir.size == 0 ? "empty" : "present")
            << " RVA=" << hex32(dir.virtualAddress)
            << " Size=" << hex32(dir.size) << "\n";
    }

    out << "\n[Imports]\n";
    for (const auto& importInfo : module.imports) {
        out << importInfo.library << "!" << importInfo.symbol
            << " Hint=" << importInfo.hint
            << " Type=" << (importInfo.importByOrdinal ? "Ordinal" : "Name") << "\n";
    }

    out << "\n[Exports]\n";
    for (const auto& exportInfo : module.exports) {
        out << exportInfo.name
            << " Ordinal=" << exportInfo.ordinal
            << " RVA=" << hex32(exportInfo.rva) << "\n";
    }

    out << "\n[Validation]\n";
    for (const auto& message : module.messages) {
        out << severityToString(message.severity) << ": " << message.text << "\n";
    }
    return true;
}

bool ReportExporter::exportJson(const ParsedModule& module, const QString& path, QString& errorText)
{
    QJsonObject root;
    root["filePath"] = module.filePath;
    root["fileSize"] = QString::number(module.fileSize);
    root["type"] = SectionAnalyzer::moduleTypeToString(static_cast<int>(module.type));
    root["validationStatus"] = module.hasErrors() ? "Errors found" : "OK";
    root["importCount"] = module.imports.size();
    root["exportCount"] = module.exports.size();

    QJsonObject coff;
    coff["machine"] = SectionAnalyzer::machineToString(module.coffHeader.machine);
    coff["machineValue"] = static_cast<int>(module.coffHeader.machine);
    coff["numberOfSections"] = static_cast<int>(module.coffHeader.numberOfSections);
    coff["timeDateStamp"] = static_cast<int>(module.coffHeader.timeDateStamp);
    coff["pointerToSymbolTable"] = static_cast<int>(module.coffHeader.pointerToSymbolTable);
    coff["numberOfSymbols"] = static_cast<int>(module.coffHeader.numberOfSymbols);
    coff["sizeOfOptionalHeader"] = static_cast<int>(module.coffHeader.sizeOfOptionalHeader);
    coff["characteristics"] = static_cast<int>(module.coffHeader.characteristics);
    coff["decodedCharacteristics"] = QJsonArray::fromStringList(SectionAnalyzer::decodeCoffCharacteristics(module.coffHeader.characteristics));
    root["coffHeader"] = coff;

    if (module.optionalHeader.present) {
        QJsonObject optional;
        optional["magic"] = static_cast<int>(module.optionalHeader.magic);
        optional["addressOfEntryPoint"] = static_cast<int>(module.optionalHeader.addressOfEntryPoint);
        optional["imageBase"] = QString::number(module.optionalHeader.imageBase);
        optional["sectionAlignment"] = static_cast<int>(module.optionalHeader.sectionAlignment);
        optional["fileAlignment"] = static_cast<int>(module.optionalHeader.fileAlignment);
        optional["sizeOfImage"] = static_cast<int>(module.optionalHeader.sizeOfImage);
        optional["sizeOfHeaders"] = static_cast<int>(module.optionalHeader.sizeOfHeaders);
        optional["subsystem"] = SectionAnalyzer::subsystemToString(module.optionalHeader.subsystem);
        optional["numberOfRvaAndSizes"] = static_cast<int>(module.optionalHeader.numberOfRvaAndSizes);
        root["optionalHeader"] = optional;
    }

    QJsonArray directories;
    for (const auto& dir : module.dataDirectories) {
        QJsonObject item;
        item["name"] = dir.name;
        item["virtualAddress"] = static_cast<int>(dir.virtualAddress);
        item["size"] = static_cast<int>(dir.size);
        directories.append(item);
    }
    root["dataDirectories"] = directories;

    QJsonArray sections;
    for (const auto& section : module.sections) {
        QJsonObject item;
        item["name"] = section.name;
        item["purpose"] = SectionAnalyzer::sectionPurpose(section.characteristics, section.name);
        item["virtualSize"] = static_cast<int>(section.virtualSize);
        item["virtualAddress"] = static_cast<int>(section.virtualAddress);
        item["sizeOfRawData"] = static_cast<int>(section.sizeOfRawData);
        item["pointerToRawData"] = static_cast<int>(section.pointerToRawData);
        item["pointerToRelocations"] = static_cast<int>(section.pointerToRelocations);
        item["pointerToLinenumbers"] = static_cast<int>(section.pointerToLinenumbers);
        item["numberOfRelocations"] = static_cast<int>(section.numberOfRelocations);
        item["numberOfLinenumbers"] = static_cast<int>(section.numberOfLinenumbers);
        item["characteristics"] = static_cast<int>(section.characteristics);
        item["flags"] = QJsonArray::fromStringList(SectionAnalyzer::decodeCharacteristics(section.characteristics));
        sections.append(item);
    }
    root["sections"] = sections;

    QJsonArray imports;
    for (const auto& importInfo : module.imports) {
        QJsonObject item;
        item["library"] = importInfo.library;
        item["symbol"] = importInfo.symbol;
        item["hint"] = static_cast<int>(importInfo.hint);
        item["ordinal"] = static_cast<int>(importInfo.ordinal);
        item["importByOrdinal"] = importInfo.importByOrdinal;
        imports.append(item);
    }
    root["imports"] = imports;

    QJsonArray exports;
    for (const auto& exportInfo : module.exports) {
        QJsonObject item;
        item["name"] = exportInfo.name;
        item["ordinal"] = static_cast<int>(exportInfo.ordinal);
        item["rva"] = static_cast<int>(exportInfo.rva);
        exports.append(item);
    }
    root["exports"] = exports;

    QJsonArray messages;
    for (const auto& message : module.messages) {
        QJsonObject item;
        item["severity"] = severityToString(message.severity);
        item["text"] = message.text;
        messages.append(item);
    }
    root["validation"] = messages;

    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        errorText = file.errorString();
        return false;
    }
    file.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    return true;
}

QString ReportExporter::severityToString(ValidationSeverity severity)
{
    switch (severity) {
    case ValidationSeverity::Info: return "Info";
    case ValidationSeverity::Warning: return "Warning";
    case ValidationSeverity::Error: return "Error";
    }
    return "Unknown";
}
