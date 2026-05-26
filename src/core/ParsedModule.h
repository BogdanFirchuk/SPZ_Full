#pragma once

#include "CoffStructures.h"
#include "ValidationMessage.h"

#include <QByteArray>
#include <QString>
#include <QVector>

enum class ModuleType
{
    Unknown,
    CoffObject,
    Pe32,
    Pe32Plus
};

struct ParsedModule
{
    QString filePath;
    ModuleType type = ModuleType::Unknown;
    qint64 fileSize = 0;
    bool hasDosHeader = false;
    bool hasPeSignature = false;
    std::uint32_t peOffset = 0;
    CoffFileHeaderInfo coffHeader;
    OptionalHeaderInfo optionalHeader;
    QVector<DataDirectoryInfo> dataDirectories;
    QVector<SectionHeaderInfo> sections;
    struct ImportInfo
    {
        QString library;
        QString symbol;
        std::uint16_t hint = 0;
        std::uint16_t ordinal = 0;
        bool importByOrdinal = false;
    };
    struct ExportInfo
    {
        QString name;
        std::uint32_t ordinal = 0;
        std::uint32_t rva = 0;
    };
    QVector<ImportInfo> imports;
    QVector<ExportInfo> exports;
    QVector<ValidationMessage> messages;
    QByteArray fileBytes;

    bool hasErrors() const
    {
        for (const auto& message : messages) {
            if (message.severity == ValidationSeverity::Error) {
                return true;
            }
        }
        return false;
    }
};
