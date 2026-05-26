#include "HexViewWidget.h"

#include <QByteArray>
#include <QFontDatabase>
#include <QString>
#include <QTextCursor>
#include <QTextStream>

HexViewWidget::HexViewWidget(QWidget* parent)
    : QPlainTextEdit(parent)
{
    setReadOnly(true);
    setLineWrapMode(QPlainTextEdit::NoWrap);
    setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    setPlaceholderText("Оберіть секцію, щоб переглянути сирі байти.");
}

void HexViewWidget::setBytes(const QByteArray& bytes, std::uint32_t baseOffset)
{
    QString text;
    QTextStream stream(&text);

    constexpr int bytesPerLine = 16;
    for (int row = 0; row < bytes.size(); row += bytesPerLine) {
        stream << QString("%1  ").arg(baseOffset + static_cast<std::uint32_t>(row), 8, 16, QLatin1Char('0')).toUpper();

        QString ascii;
        for (int col = 0; col < bytesPerLine; ++col) {
            const int index = row + col;
            if (index < bytes.size()) {
                const auto value = static_cast<unsigned char>(bytes.at(index));
                stream << QString("%1 ").arg(value, 2, 16, QLatin1Char('0')).toUpper();
                ascii += (value >= 32 && value <= 126) ? QChar(value) : QChar('.');
            } else {
                stream << "   ";
                ascii += ' ';
            }
            if (col == 7) {
                stream << ' ';
            }
        }
        stream << " |" << ascii << "|\n";
    }

    setPlainText(text);
    moveCursor(QTextCursor::Start);
}

void HexViewWidget::clearView()
{
    clear();
}
