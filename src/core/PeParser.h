#pragma once

#include "ParsedModule.h"

#include <QByteArray>
#include <QString>

class BinaryReader;

class PeParser
{
public:
    ParsedModule parse(const QString& filePath, const QByteArray& data) const;

private:
    bool parsePeImage(ParsedModule& module, const BinaryReader& reader) const;
    bool parseOptionalHeader(ParsedModule& module, const BinaryReader& reader, std::uint64_t offset, std::uint16_t size) const;
    void parseDataDirectories(ParsedModule& module, const BinaryReader& reader, std::uint64_t optionalOffset, std::uint16_t optionalSize) const;
    void parseSections(ParsedModule& module, const BinaryReader& reader, std::uint64_t sectionTableOffset) const;
    void validatePeLayout(ParsedModule& module) const;
    void parseImports(ParsedModule& module, const BinaryReader& reader) const;
    void parseExports(ParsedModule& module, const BinaryReader& reader) const;
    bool rvaToOffset(const ParsedModule& module, std::uint32_t rva, std::uint64_t& offset) const;
    QString readAsciiZ(const BinaryReader& reader, std::uint64_t offset, std::uint64_t maxBytes = 4096) const;
};
