#pragma once

#include <QPlainTextEdit>

#include <cstdint>

class HexViewWidget : public QPlainTextEdit
{
    Q_OBJECT

public:
    explicit HexViewWidget(QWidget* parent = nullptr);

    void setBytes(const QByteArray& bytes, std::uint32_t baseOffset);
    void clearView();
};
