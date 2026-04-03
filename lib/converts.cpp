#include <iomanip>
#include <sstream>
#include <string>
#include <cstdint>
#include <iostream>


std::string 
macToString (const uint8_t sha[6])
{
    std::stringstream ss;
    for (int i = 0; i < 6; ++i) {
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(sha[i]);
        if (i < 5) {
            ss << ":";
        }
    }

    return ss.str();
}


std::string ipToString(const uint8_t spa[4]) {
    std::stringstream ss;

    ss << std::dec << (int)spa[0] << "." 
       << (int)spa[1] << "." 
       << (int)spa[2] << "." 
       << (int)spa[3];
       
    return ss.str();
}
