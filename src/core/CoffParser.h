#pragma once

#include "ParsedModule.h"

#include <QByteArray>
#include <QString>

class BinaryReader;

class CoffParser
{
public:
    ParsedModule parseObject(const QString& filePath, const QByteArray& data) const;

    static bool readCoffHeader(const BinaryReader& reader, std::uint64_t offset, CoffFileHeaderInfo& header);
    static bool readSectionHeader(const BinaryReader& reader, std::uint64_t offset, SectionHeaderInfo& section);
    static bool validateSectionRange(const BinaryReader& reader, const SectionHeaderInfo& section, QString& errorText);

private:
    static bool looksLikeCoffObject(const CoffFileHeaderInfo& header, qsizetype fileSize);
    static void resolveObjectSectionNames(const BinaryReader& reader, const CoffFileHeaderInfo& header, QVector<SectionHeaderInfo>& sections);
};
