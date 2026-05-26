#include "PeParser.h"

#include "BinaryReader.h"
#include "CoffParser.h"

#include <algorithm>

namespace {
bool isArchive(const QByteArray& data)
{
    return data.size() >= 8 && data.left(8) == QByteArray("!<arch>\n", 8);
}

bool parseArchiveMemberSize(const QByteArray& data, qsizetype headerOffset, std::uint64_t& size)
{
    if (headerOffset + 60 > data.size()) {
        return false;
    }
    bool ok = false;
    const QByteArray sizeField = data.mid(headerOffset + 48, 10).trimmed();
    size = sizeField.toULongLong(&ok, 10);
    return ok;
}

QString directoryName(int index)
{
    static const char* names[] = {
        "Export Table", "Import Table", "Resource Table", "Exception Table",
        "Certificate Table", "Base Relocation Table", "Debug", "Architecture",
        "Global Ptr", "TLS Table", "Load Config Table", "Bound Import",
        "IAT", "Delay Import Descriptor", "CLR Runtime Header", "Reserved"
    };
    if (index >= 0 && index < 16) {
        return names[index];
    }
    return QString("Directory %1").arg(index);
}
}

ParsedModule PeParser::parse(const QString& filePath, const QByteArray& data) const
{
    ParsedModule module;
    module.filePath = filePath;
    module.fileSize = data.size();
    module.fileBytes = data;

    BinaryReader reader(data);
    if (reader.size() < 2) {
        module.messages << ValidationMessage::error("Файл занадто малий для аналізу.");
        return module;
    }

    std::uint16_t mz = 0;
    reader.readUInt16(0, mz);
    if (mz == 0x5a4d) {
        parsePeImage(module, reader);
        return module;
    }

    if (isArchive(data)) {
        CoffParser coffParser;
        qsizetype offset = 8;
        int memberIndex = 0;
        while (offset + 60 <= data.size()) {
            std::uint64_t memberSize = 0;
            if (!parseArchiveMemberSize(data, offset, memberSize)) {
                break;
            }

            const qsizetype contentOffset = offset + 60;
            if (memberSize <= static_cast<std::uint64_t>(data.size() - contentOffset)) {
                QByteArray member = data.mid(contentOffset, static_cast<qsizetype>(memberSize));
                ParsedModule parsedMember = coffParser.parseObject(filePath, member);
                if (parsedMember.type == ModuleType::CoffObject) {
                    parsedMember.messages.prepend(ValidationMessage::warning(
                        QString("Виявлено COFF archive (.lib). Показано перший валідний COFF member #%1; зміщення секцій відносні до цього member.").arg(memberIndex + 1)));
                    return parsedMember;
                }
            }

            offset = contentOffset + static_cast<qsizetype>(memberSize);
            if (offset % 2 != 0) {
                ++offset;
            }
            ++memberIndex;
        }

        module.messages << ValidationMessage::error("Виявлено COFF archive (.lib), але валідний COFF object member не знайдено.");
        return module;
    }

    CoffParser coffParser;
    ParsedModule coff = coffParser.parseObject(filePath, data);
    if (coff.type == ModuleType::CoffObject) {
        return coff;
    }

    module.messages << ValidationMessage::error("Файл не є PE image і не схожий на COFF object file.");
    return module;
}

bool PeParser::parsePeImage(ParsedModule& module, const BinaryReader& reader) const
{
    module.hasDosHeader = true;
    if (!reader.canRead(0, 64)) {
        module.messages << ValidationMessage::error("Файл занадто малий для DOS Header.");
        return false;
    }

    std::uint32_t peOffset = 0;
    if (!reader.readUInt32(0x3c, peOffset)) {
        module.messages << ValidationMessage::error("Не вдалося прочитати поле e_lfanew.");
        return false;
    }
    module.peOffset = peOffset;

    if (!reader.canRead(peOffset, 4)) {
        module.messages << ValidationMessage::error("e_lfanew виходить за межі файлу.");
        return false;
    }

    std::uint32_t signature = 0;
    reader.readUInt32(peOffset, signature);
    if (signature != kPeSignature) {
        module.messages << ValidationMessage::error("PE Signature неправильна.");
        return false;
    }
    module.hasPeSignature = true;

    const std::uint64_t coffOffset = static_cast<std::uint64_t>(peOffset) + 4;
    if (!reader.canRead(coffOffset, kCoffFileHeaderSize)) {
        module.messages << ValidationMessage::error("COFF File Header виходить за межі файлу.");
        return false;
    }

    if (!CoffParser::readCoffHeader(reader, coffOffset, module.coffHeader)) {
        module.messages << ValidationMessage::error("Не вдалося прочитати COFF File Header.");
        return false;
    }

    if (module.coffHeader.numberOfSections == 0 || module.coffHeader.numberOfSections > 96) {
        module.messages << ValidationMessage::error("NumberOfSections має некоректне значення.");
    }

    const std::uint64_t optionalOffset = coffOffset + kCoffFileHeaderSize;
    if (module.coffHeader.sizeOfOptionalHeader > 0) {
        parseOptionalHeader(module, reader, optionalOffset, module.coffHeader.sizeOfOptionalHeader);
        parseDataDirectories(module, reader, optionalOffset, module.coffHeader.sizeOfOptionalHeader);
    } else {
        module.messages << ValidationMessage::warning("PE-файл не має Optional Header.");
    }

    const std::uint64_t sectionTableOffset = optionalOffset + module.coffHeader.sizeOfOptionalHeader;
    const std::uint64_t sectionTableSize = static_cast<std::uint64_t>(module.coffHeader.numberOfSections) * kSectionHeaderSize;
    if (!reader.canRead(sectionTableOffset, sectionTableSize)) {
        module.messages << ValidationMessage::error("Таблиця секцій виходить за межі файлу.");
        return false;
    }

    parseSections(module, reader, sectionTableOffset);
    validatePeLayout(module);
    parseExports(module, reader);
    parseImports(module, reader);
    if (!module.hasErrors()) {
        module.messages << ValidationMessage::info("PE image прочитано успішно.");
    }
    return !module.hasErrors();
}

bool PeParser::parseOptionalHeader(ParsedModule& module, const BinaryReader& reader, std::uint64_t offset, std::uint16_t size) const
{
    if (!reader.canRead(offset, size) || size < 96) {
        module.messages << ValidationMessage::error("Optional Header виходить за межі файлу або занадто малий.");
        return false;
    }

    OptionalHeaderInfo header;
    header.present = true;
    if (!reader.readUInt16(offset, header.magic)) {
        module.messages << ValidationMessage::error("Не вдалося прочитати Magic Optional Header.");
        return false;
    }

    header.isPe32Plus = header.magic == kPe32PlusMagic;
    if (header.magic == kPe32Magic) {
        module.type = ModuleType::Pe32;
        std::uint32_t imageBase32 = 0;
        reader.readUInt32(offset + 28, imageBase32);
        header.imageBase = imageBase32;
    } else if (header.magic == kPe32PlusMagic) {
        module.type = ModuleType::Pe32Plus;
        reader.readUInt64(offset + 24, header.imageBase);
    } else {
        module.type = ModuleType::Unknown;
        module.messages << ValidationMessage::error("Unknown Optional Header Magic.");
        module.optionalHeader = header;
        return false;
    }

    reader.readUInt32(offset + 16, header.addressOfEntryPoint);
    const std::uint64_t commonOffset = header.isPe32Plus ? offset + 32 : offset + 32;
    reader.readUInt32(commonOffset, header.sectionAlignment);
    reader.readUInt32(commonOffset + 4, header.fileAlignment);
    reader.readUInt32(commonOffset + 24, header.sizeOfImage);
    reader.readUInt32(commonOffset + 28, header.sizeOfHeaders);
    reader.readUInt16(commonOffset + 36, header.subsystem);
    reader.readUInt32(header.isPe32Plus ? offset + 108 : offset + 92, header.numberOfRvaAndSizes);

    module.optionalHeader = header;
    return true;
}

void PeParser::parseDataDirectories(ParsedModule& module, const BinaryReader& reader, std::uint64_t optionalOffset, std::uint16_t optionalSize) const
{
    if (!module.optionalHeader.present) {
        return;
    }

    const std::uint64_t dataDirOffset = optionalOffset + (module.optionalHeader.isPe32Plus ? 112 : 96);
    if (dataDirOffset > optionalOffset + optionalSize) {
        module.messages << ValidationMessage::warning("Data Directories відсутні або обрізані.");
        return;
    }

    const std::uint32_t count = std::min<std::uint32_t>(module.optionalHeader.numberOfRvaAndSizes, 16);
    for (std::uint32_t i = 0; i < count; ++i) {
        const std::uint64_t entryOffset = dataDirOffset + static_cast<std::uint64_t>(i) * 8;
        if (!reader.canRead(entryOffset, 8) || entryOffset + 8 > optionalOffset + optionalSize) {
            module.messages << ValidationMessage::warning("Частина Data Directories виходить за межі Optional Header.");
            break;
        }

        DataDirectoryInfo dir;
        dir.name = directoryName(static_cast<int>(i));
        reader.readUInt32(entryOffset, dir.virtualAddress);
        reader.readUInt32(entryOffset + 4, dir.size);
        module.dataDirectories << dir;
    }
}

void PeParser::parseSections(ParsedModule& module, const BinaryReader& reader, std::uint64_t sectionTableOffset) const
{
    for (std::uint16_t i = 0; i < module.coffHeader.numberOfSections; ++i) {
        SectionHeaderInfo section;
        const std::uint64_t offset = sectionTableOffset + static_cast<std::uint64_t>(i) * kSectionHeaderSize;
        if (!CoffParser::readSectionHeader(reader, offset, section)) {
            module.messages << ValidationMessage::error(QString("Не вдалося прочитати Section Header #%1.").arg(i + 1));
            continue;
        }

        QString rangeError;
        if (!CoffParser::validateSectionRange(reader, section, rangeError)) {
            module.messages << ValidationMessage::error(QString("%1: %2").arg(section.name, rangeError));
        }
        module.sections << section;
    }
}

void PeParser::validatePeLayout(ParsedModule& module) const
{
    if (!module.optionalHeader.present) {
        return;
    }

    const auto fileAlignment = module.optionalHeader.fileAlignment;
    const auto sectionAlignment = module.optionalHeader.sectionAlignment;
    if (fileAlignment == 0) {
        module.messages << ValidationMessage::error("FileAlignment дорівнює нулю.");
    }
    if (sectionAlignment == 0) {
        module.messages << ValidationMessage::error("SectionAlignment дорівнює нулю.");
    }
    if (fileAlignment != 0 && sectionAlignment != 0 && sectionAlignment < fileAlignment) {
        module.messages << ValidationMessage::warning("SectionAlignment менший за FileAlignment.");
    }

    std::uint32_t previousRva = 0;
    bool first = true;
    for (const auto& section : module.sections) {
        if (!first && section.virtualAddress < previousRva) {
            module.messages << ValidationMessage::warning(QString("%1: секції не впорядковані за VirtualAddress.").arg(section.name));
        }
        first = false;
        previousRva = section.virtualAddress;

        if (fileAlignment > 0 && section.pointerToRawData != 0 && (section.pointerToRawData % fileAlignment) != 0) {
            module.messages << ValidationMessage::warning(QString("%1: PointerToRawData не вирівняний за FileAlignment.").arg(section.name));
        }
        if (sectionAlignment > 0 && section.virtualAddress != 0 && (section.virtualAddress % sectionAlignment) != 0) {
            module.messages << ValidationMessage::warning(QString("%1: VirtualAddress не вирівняний за SectionAlignment.").arg(section.name));
        }
    }
}

bool PeParser::rvaToOffset(const ParsedModule& module, std::uint32_t rva, std::uint64_t& offset) const
{
    if (module.optionalHeader.present && rva < module.optionalHeader.sizeOfHeaders) {
        offset = rva;
        return offset < static_cast<std::uint64_t>(module.fileBytes.size());
    }

    for (const auto& section : module.sections) {
        const std::uint32_t mappedSize = std::max(section.virtualSize, section.sizeOfRawData);
        if (mappedSize == 0) {
            continue;
        }
        if (rva >= section.virtualAddress && rva < section.virtualAddress + mappedSize) {
            offset = static_cast<std::uint64_t>(section.pointerToRawData) + (rva - section.virtualAddress);
            return offset < static_cast<std::uint64_t>(module.fileBytes.size());
        }
    }
    return false;
}

QString PeParser::readAsciiZ(const BinaryReader& reader, std::uint64_t offset, std::uint64_t maxBytes) const
{
    QByteArray bytes;
    for (std::uint64_t i = 0; i < maxBytes; ++i) {
        std::uint8_t ch = 0;
        if (!reader.readUInt8(offset + i, ch)) {
            break;
        }
        if (ch == 0) {
            break;
        }
        bytes.append(static_cast<char>(ch));
    }
    return QString::fromLatin1(bytes);
}

void PeParser::parseExports(ParsedModule& module, const BinaryReader& reader) const
{
    if (module.dataDirectories.isEmpty() || module.dataDirectories.at(0).virtualAddress == 0) {
        return;
    }

    std::uint64_t exportOffset = 0;
    if (!rvaToOffset(module, module.dataDirectories.at(0).virtualAddress, exportOffset) || !reader.canRead(exportOffset, 40)) {
        module.messages << ValidationMessage::warning("Export Table заявлена, але її не вдалося відобразити у файловий offset.");
        return;
    }

    std::uint32_t ordinalBase = 0;
    std::uint32_t numberOfNames = 0;
    std::uint32_t addressOfFunctions = 0;
    std::uint32_t addressOfNames = 0;
    std::uint32_t addressOfNameOrdinals = 0;
    reader.readUInt32(exportOffset + 16, ordinalBase);
    reader.readUInt32(exportOffset + 24, numberOfNames);
    reader.readUInt32(exportOffset + 28, addressOfFunctions);
    reader.readUInt32(exportOffset + 32, addressOfNames);
    reader.readUInt32(exportOffset + 36, addressOfNameOrdinals);

    const std::uint32_t maxNames = std::min<std::uint32_t>(numberOfNames, 4096);
    for (std::uint32_t i = 0; i < maxNames; ++i) {
        std::uint64_t namePtrOffset = 0;
        std::uint64_t ordinalIndexOffset = 0;
        if (!rvaToOffset(module, addressOfNames + i * 4, namePtrOffset)
            || !rvaToOffset(module, addressOfNameOrdinals + i * 2, ordinalIndexOffset)) {
            break;
        }

        std::uint32_t nameRva = 0;
        std::uint16_t ordinalIndex = 0;
        if (!reader.readUInt32(namePtrOffset, nameRva) || !reader.readUInt16(ordinalIndexOffset, ordinalIndex)) {
            break;
        }

        std::uint64_t nameOffset = 0;
        std::uint64_t functionRvaOffset = 0;
        if (!rvaToOffset(module, nameRva, nameOffset)
            || !rvaToOffset(module, addressOfFunctions + static_cast<std::uint32_t>(ordinalIndex) * 4, functionRvaOffset)) {
            continue;
        }

        std::uint32_t functionRva = 0;
        reader.readUInt32(functionRvaOffset, functionRva);
        ParsedModule::ExportInfo exportInfo;
        exportInfo.name = readAsciiZ(reader, nameOffset);
        exportInfo.ordinal = ordinalBase + ordinalIndex;
        exportInfo.rva = functionRva;
        if (!exportInfo.name.isEmpty()) {
            module.exports << exportInfo;
        }
    }

    if (numberOfNames > maxNames) {
        module.messages << ValidationMessage::warning("Export Table містить забагато імен; показано перші 4096.");
    }
}

void PeParser::parseImports(ParsedModule& module, const BinaryReader& reader) const
{
    if (module.dataDirectories.size() < 2 || module.dataDirectories.at(1).virtualAddress == 0) {
        return;
    }

    std::uint64_t importOffset = 0;
    if (!rvaToOffset(module, module.dataDirectories.at(1).virtualAddress, importOffset)) {
        module.messages << ValidationMessage::warning("Import Table заявлена, але її не вдалося відобразити у файловий offset.");
        return;
    }

    const bool is64 = module.optionalHeader.isPe32Plus;
    constexpr std::uint64_t ordinalFlag32 = 0x80000000ull;
    constexpr std::uint64_t ordinalFlag64 = 0x8000000000000000ull;

    for (std::uint32_t descriptor = 0; descriptor < 512; ++descriptor) {
        const std::uint64_t descriptorOffset = importOffset + static_cast<std::uint64_t>(descriptor) * 20;
        if (!reader.canRead(descriptorOffset, 20)) {
            break;
        }

        std::uint32_t originalFirstThunk = 0;
        std::uint32_t nameRva = 0;
        std::uint32_t firstThunk = 0;
        reader.readUInt32(descriptorOffset, originalFirstThunk);
        reader.readUInt32(descriptorOffset + 12, nameRva);
        reader.readUInt32(descriptorOffset + 16, firstThunk);
        if (originalFirstThunk == 0 && nameRva == 0 && firstThunk == 0) {
            break;
        }

        std::uint64_t dllNameOffset = 0;
        QString library = QString("DLL_%1").arg(descriptor + 1);
        if (rvaToOffset(module, nameRva, dllNameOffset)) {
            library = readAsciiZ(reader, dllNameOffset);
        }

        const std::uint32_t thunkRva = originalFirstThunk != 0 ? originalFirstThunk : firstThunk;
        std::uint64_t thunkOffset = 0;
        if (!rvaToOffset(module, thunkRva, thunkOffset)) {
            module.messages << ValidationMessage::warning(QString("%1: не вдалося прочитати import thunk table.").arg(library));
            continue;
        }

        for (std::uint32_t index = 0; index < 4096; ++index) {
            const std::uint64_t entryOffset = thunkOffset + static_cast<std::uint64_t>(index) * (is64 ? 8 : 4);
            std::uint64_t thunkValue = 0;
            if (is64) {
                if (!reader.readUInt64(entryOffset, thunkValue)) {
                    break;
                }
            } else {
                std::uint32_t thunkValue32 = 0;
                if (!reader.readUInt32(entryOffset, thunkValue32)) {
                    break;
                }
                thunkValue = thunkValue32;
            }
            if (thunkValue == 0) {
                break;
            }

            ParsedModule::ImportInfo importInfo;
            importInfo.library = library;
            const bool byOrdinal = (thunkValue & (is64 ? ordinalFlag64 : ordinalFlag32)) != 0;
            importInfo.importByOrdinal = byOrdinal;
            if (byOrdinal) {
                importInfo.ordinal = static_cast<std::uint16_t>(thunkValue & 0xffff);
                importInfo.symbol = QString("Ordinal %1").arg(importInfo.ordinal);
            } else {
                std::uint64_t hintNameOffset = 0;
                if (!rvaToOffset(module, static_cast<std::uint32_t>(thunkValue), hintNameOffset) || !reader.canRead(hintNameOffset, 2)) {
                    continue;
                }
                reader.readUInt16(hintNameOffset, importInfo.hint);
                importInfo.symbol = readAsciiZ(reader, hintNameOffset + 2);
            }

            if (!importInfo.symbol.isEmpty()) {
                module.imports << importInfo;
            }
        }
    }
}
