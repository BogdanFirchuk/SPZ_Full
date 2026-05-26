#include "gui/MainWindow.h"

#include <QApplication>

int main(int argc, char* argv[])
{
    QApplication app(argc, argv);
    QApplication::setApplicationName("COFF Module Viewer");
    QApplication::setOrganizationName("CourseProject");

    MainWindow window;
    window.show();

    return app.exec();
}

