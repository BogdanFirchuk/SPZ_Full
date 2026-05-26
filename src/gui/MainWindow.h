#pragma once

#include "core/ParsedModule.h"

#include <QMainWindow>

class HexViewWidget;
class QLabel;
class SectionMapWidget;
class QTableWidget;
class QTabWidget;
class QTextEdit;
class QTreeWidget;
class QWidget;

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget* parent = nullptr);

private slots:
    void openFile();
    void exportTxt();
    void exportJson();
    void showAbout();
    void sectionSelectionChanged();

private:
    void createActions();
    void createLayout();
    void loadFile(const QString& filePath);
    void refreshUi();
    void populateTree();
    void populateHeaders();
    void populateOverview();
    void populateSections();
    void populateDirectories();
    void populateImports();
    void populateExports();
    void populateValidation();
    void addHeaderRow(const QString& name, const QString& value);
    void addSectionRow(int row, const SectionHeaderInfo& section);
    void updateSectionDetails(int row);
    void addDetailRow(const QString& name, const QString& value);
    void exportReport(bool json);
    QByteArray sectionBytes(const SectionHeaderInfo& section) const;
    QTableWidget* createTable(const QStringList& headers);
    QWidget* createOverviewTab();
    QWidget* createSectionsTab();
    void applyTheme();

    ParsedModule m_module;
    bool m_hasModule = false;

    QLabel* m_fileNameLabel = nullptr;
    QLabel* m_typeLabel = nullptr;
    QLabel* m_machineLabel = nullptr;
    QLabel* m_sectionsLabel = nullptr;
    QLabel* m_validationLabel = nullptr;
    QTableWidget* m_directoryTable = nullptr;
    QTableWidget* m_importTable = nullptr;
    QTableWidget* m_exportTable = nullptr;
    QTableWidget* m_sectionDetailTable = nullptr;
    SectionMapWidget* m_sectionMap = nullptr;
    QTreeWidget* m_tree = nullptr;
    QTabWidget* m_tabs = nullptr;
    QTableWidget* m_headerTable = nullptr;
    QTableWidget* m_sectionTable = nullptr;
    HexViewWidget* m_hexView = nullptr;
    QTableWidget* m_validationTable = nullptr;
};
