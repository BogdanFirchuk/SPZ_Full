#include "CoffParser.h"

#include "BinaryReader.h"

#include <limits>

ParsedModule CoffParser::parseObject(const QString& filePath, const QByteArray& data) const
{
    ParsedModule module;
    module.filePath = filePath;
    module.fileSize = data.size();
    module.fileBytes = data;

    BinaryReader reader(data);
    if (reader.size() < static_cast<qsizetype>(kCoffFileHeaderSize)) {
        module.messages << ValidationMessage::error("Файл занадто малий для COFF File Header.");
        return module;
    }

    CoffFileHeaderInfo header;
    if (!readCoffHeader(reader, 0, header) || !looksLikeCoffObject(header, reader.size())) {
        module.messages << ValidationMessage::error("Файл не схожий на COFF object file.");
        return module;
    }

    module.type = ModuleType::CoffObject;
    module.coffHeader = header;

    const std::uint64_t sectionTableOffset = kCoffFileHeaderSize + header.sizeOfOptionalHeader;
    const std::uint64_t sectionTableSize = static_cast<std::uint64_t>(header.numberOfSections) * kSectionHeaderSize;
    if (!reader.canRead(sectionTableOffset, sectionTableSize)) {
        module.messages << ValidationMessage::error("Таблиця секцій виходить за межі файлу.");
        return module;
    }

    for (std::uint16_t i = 0; i < header.numberOfSections; ++i) {
        SectionHeaderInfo section;
        const std::uint64_t offset = sectionTableOffset + static_cast<std::uint64_t>(i) * kSectionHeaderSize;
        if (!readSectionHeader(reader, offset, section)) {
            module.messages << ValidationMessage::error(QString("Не вдалося прочитати Section Header #%1.").arg(i + 1));
            continue;
        }

        QString rangeError;
        if (!validateSectionRange(reader, section, rangeError)) {
            module.messages << ValidationMessage::error(QString("%1: %2").arg(section.name, rangeError));
        }
        module.sections << section;
    }
    resolveObjectSectionNames(reader, header, module.sections);

    if (!module.hasErrors()) {
        module.messages << ValidationMessage::info("COFF object file прочитано успішно.");
    }
    return module;
}

bool CoffParser::readCoffHeader(const BinaryReader& reader, std::uint64_t offset, CoffFileHeaderInfo& header)
{
    return reader.readUInt16(offset + 0, header.machine)
        && reader.readUInt16(offset + 2, header.numberOfSections)
        && reader.readUInt32(offset + 4, header.timeDateStamp)
        && reader.readUInt32(offset + 8, header.pointerToSymbolTable)
        && reader.readUInt32(offset + 12, header.numberOfSymbols)
        && reader.readUInt16(offset + 16, header.sizeOfOptionalHeader)
        && reader.readUInt16(offset + 18, header.characteristics);
}

bool CoffParser::readSectionHeader(const BinaryReader& reader, std::uint64_t offset, SectionHeaderInfo& section)
{
    section.name = reader.readFixedAscii(offset, 8);
    return reader.readUInt32(offset + 8, section.virtualSize)
        && reader.readUInt32(offset + 12, section.virtualAddress)
        && reader.readUInt32(offset + 16, section.sizeOfRawData)
        && reader.readUInt32(offset + 20, section.pointerToRawData)
        && reader.readUInt32(offset + 24, section.pointerToRelocations)
        && reader.readUInt32(offset + 28, section.pointerToLinenumbers)
        && reader.readUInt16(offset + 32, section.numberOfRelocations)
        && reader.readUInt16(offset + 34, section.numberOfLinenumbers)
        && reader.readUInt32(offset + 36, section.characteristics);
}

bool CoffParser::validateSectionRange(const BinaryReader& reader, const SectionHeaderInfo& section, QString& errorText)
{
    if (section.sizeOfRawData == 0) {
        return true;
    }
    if (!reader.canRead(section.pointerToRawData, section.sizeOfRawData)) {
        errorText = "PointerToRawData + SizeOfRawData виходить за межі файлу.";
        return false;
    }
    return true;
}

bool CoffParser::looksLikeCoffObject(const CoffFileHeaderInfo& header, qsizetype fileSize)
{
    if (header.numberOfSections == 0 || header.numberOfSections > 96) {
        return false;
    }
    const bool knownMachine = header.machine == 0x014c || header.machine == 0x8664
        || header.machine == 0x01c0 || header.machine == 0xaa64 || header.machine == 0;
    if (!knownMachine) {
        return false;
    }
    const std::uint64_t sectionOffset = kCoffFileHeaderSize + header.sizeOfOptionalHeader;
    const std::uint64_t sectionBytes = static_cast<std::uint64_t>(header.numberOfSections) * kSectionHeaderSize;
    return sectionOffset <= static_cast<std::uint64_t>(fileSize)
        && sectionBytes <= static_cast<std::uint64_t>(fileSize) - sectionOffset;
}

void CoffParser::resolveObjectSectionNames(const BinaryReader& reader, const CoffFileHeaderInfo& header, QVector<SectionHeaderInfo>& sections)
{
    if (header.pointerToSymbolTable == 0 || header.numberOfSymbols == 0) {
        return;
    }

    const std::uint64_t stringTableOffset = static_cast<std::uint64_t>(header.pointerToSymbolTable)
        + static_cast<std::uint64_t>(header.numberOfSymbols) * 18;
    std::uint32_t stringTableSize = 0;
    if (!reader.readUInt32(stringTableOffset, stringTableSize) || stringTableSize < 4) {
        return;
    }

    for (auto& section : sections) {
        if (!section.name.startsWith('/')) {
            continue;
        }

        bool ok = false;
        const std::uint32_t nameOffset = section.name.mid(1).toUInt(&ok, 10);
        if (!ok || nameOffset >= stringTableSize) {
            continue;
        }

        const std::uint64_t absoluteNameOffset = stringTableOffset + nameOffset;
        QByteArray nameBytes;
        const std::uint64_t maxBytes = stringTableSize - nameOffset;
        if (!reader.readBytes(absoluteNameOffset, maxBytes, nameBytes)) {
            continue;
        }

        const int zeroIndex = nameBytes.indexOf('\0');
        if (zeroIndex >= 0) {
            nameBytes.truncate(zeroIndex);
        }
        if (!nameBytes.isEmpty()) {
            section.name = QString::fromLatin1(nameBytes);
        }
    }
}
