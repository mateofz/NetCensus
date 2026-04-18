#ifndef COLORIZER_H
#define COLORIZER_H


#include <string>



class Colorizer 
{
public:
    static std::string red(const std::string& text);
    static std::string green(const std::string& text);
    static std::string blue(const std::string& text);

    //bold
    static std::string bRed(const std::string& text); 
    static std::string bGreen(const std::string& text);
    static std::string bBlue(const std::string& text);
};

#endif
