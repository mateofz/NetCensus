#include "../header/colorizer.h"
#include <string>



std::string Colorizer::red(const std::string& text) 
{
        return "\033[31m" + text + "\033[0m";
}

std::string Colorizer::green(const std::string& text)
{
        return "\033[32m" + text + "\033[0m";
}


std::string Colorizer::blue(const std::string& text) 
{
        return "\033[34m" + text + "\033[0m";
}

std::string Colorizer::bRed(const std::string& text) 
{
    return "\033[1;31m" + text + "\033[0m";
}

std::string Colorizer::bGreen(const std::string& text) 
{
        return "\033[1;32m" + text + "\033[0m";
}

std::string Colorizer::bBlue(const std::string& text) 
{
        return "\033[1;34m" + text + "\033[0m";
}




