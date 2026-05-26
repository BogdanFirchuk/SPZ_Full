#pragma once

#include <QString>
#include <QStringList>

#include <cstdint>

class SectionAnalyzer
{
public:
    static QStringList decodeCharacteristics(std::uint32_t characteristics);
    static QStringList decodeCoffCharacteristics(std::uint16_t characteristics);
    static QString sectionPurpose(std::uint32_t characteristics, const QString& name);
    static QString machineToString(std::uint16_t machine);
    static QString subsystemToString(std::uint16_t subsystem);
    static QString moduleTypeToString(int typeValue);
};
