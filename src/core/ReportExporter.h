#pragma once

#include "ParsedModule.h"

#include <QString>

class ReportExporter
{
public:
    static bool exportTxt(const ParsedModule& module, const QString& path, QString& errorText);
    static bool exportJson(const ParsedModule& module, const QString& path, QString& errorText);

private:
    static QString severityToString(ValidationSeverity severity);
};

