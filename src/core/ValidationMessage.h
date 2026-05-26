#pragma once

#include <QString>

enum class ValidationSeverity
{
    Info,
    Warning,
    Error
};

struct ValidationMessage
{
    ValidationSeverity severity = ValidationSeverity::Info;
    QString text;

    static ValidationMessage info(const QString& message)
    {
        return {ValidationSeverity::Info, message};
    }

    static ValidationMessage warning(const QString& message)
    {
        return {ValidationSeverity::Warning, message};
    }

    static ValidationMessage error(const QString& message)
    {
        return {ValidationSeverity::Error, message};
    }
};
