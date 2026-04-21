#include "PEAnalyzer.h"
#include <QtWidgets/QApplication>

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    PEAnalyzer window;
    window.show();
    return app.exec();
}
