#include "SectionMapWidget.h"

#include "core/SectionAnalyzer.h"

#include <QPainter>
#include <QPaintEvent>
#include <QSizePolicy>

namespace {
QColor colorForSection(const SectionHeaderInfo& section)
{
    const auto purpose = SectionAnalyzer::sectionPurpose(section.characteristics, section.name);
    if (purpose == "Code") return QColor("#3B82F6");
    if (purpose == "Writable data") return QColor("#F59E0B");
    if (purpose == "Resources") return QColor("#A855F7");
    if (purpose == "Relocations") return QColor("#64748B");
    if (purpose == "Read-only data") return QColor("#22C55E");
    return QColor("#14B8A6");
}
}

SectionMapWidget::SectionMapWidget(QWidget* parent)
    : QWidget(parent)
{
    setMinimumHeight(92);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
}

void SectionMapWidget::setModule(const ParsedModule& module)
{
    m_module = module;
    m_hasModule = true;
    update();
}

void SectionMapWidget::clearMap()
{
    m_hasModule = false;
    m_module = ParsedModule {};
    update();
}

void SectionMapWidget::paintEvent(QPaintEvent* event)
{
    Q_UNUSED(event);

    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.fillRect(rect(), QColor("#111827"));

    const QRect track = rect().adjusted(16, 28, -16, -28);
    painter.setPen(QColor("#334155"));
    painter.setBrush(QColor("#1E293B"));
    painter.drawRoundedRect(track, 8, 8);

    if (!m_hasModule || m_module.fileSize <= 0 || m_module.sections.isEmpty()) {
        painter.setPen(QColor("#94A3B8"));
        painter.drawText(rect(), Qt::AlignCenter, "Open a module to see section layout");
        return;
    }

    painter.setPen(QColor("#CBD5E1"));
    painter.drawText(16, 18, "File section map");

    for (const auto& section : m_module.sections) {
        if (section.sizeOfRawData == 0) {
            continue;
        }

        const double startRatio = static_cast<double>(section.pointerToRawData) / static_cast<double>(m_module.fileSize);
        const double widthRatio = static_cast<double>(section.sizeOfRawData) / static_cast<double>(m_module.fileSize);
        int x = track.left() + static_cast<int>(startRatio * track.width());
        int w = qMax(5, static_cast<int>(widthRatio * track.width()));
        if (x + w > track.right()) {
            w = track.right() - x;
        }
        if (w <= 0) {
            continue;
        }

        QRect segment(x, track.top() + 4, w, track.height() - 8);
        painter.setPen(Qt::NoPen);
        painter.setBrush(colorForSection(section));
        painter.drawRoundedRect(segment, 5, 5);

        if (segment.width() > 44) {
            painter.setPen(QColor("#F8FAFC"));
            painter.drawText(segment.adjusted(6, 0, -6, 0), Qt::AlignVCenter | Qt::AlignLeft, section.name);
        }
    }
}
