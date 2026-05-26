#pragma once

#include "ValidationMessage.h"

#include <QVector>

struct ValidationResult
{
    QVector<ValidationMessage> messages;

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

