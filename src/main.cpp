#include <exception>
#include <iostream>
#include <string_view>
#include <utility>

#include "nids/app/Application.hpp"
#include "nids/config/RuntimeConfig.hpp"

int main(int argc, char** argv) {
    for (int index = 1; index < argc; ++index) {
        const std::string_view argument(argv[index]);
        if (argument == "--help" || argument == "-h") {
            std::cout << nids::config::buildUsage(argc > 0 ? argv[0] : "nids_sensor");
            return 0;
        }
    }

    try {
        nids::config::RuntimeConfig config = nids::config::parseCommandLine(argc, argv);
        nids::app::Application application(std::move(config));
        return application.run();
    } catch (const std::exception& exception) {
        std::cerr << "error: " << exception.what() << "\n\n";
        std::cerr << nids::config::buildUsage(argc > 0 ? argv[0] : "nids_sensor");
        return 1;
    }
}
