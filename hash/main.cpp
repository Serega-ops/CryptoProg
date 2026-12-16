#include <cryptopp/sha.h>
#include <cryptopp/files.h>
#include <cryptopp/hex.h>
#include <cryptopp/filters.h>
#include <iostream>
#include <string>

using namespace CryptoPP;

std::string hashFile(const std::string& filename) {
    SHA256 hash;
    std::string hexDigest;

    FileSource(filename.c_str(), true,
        new HashFilter(hash,
            new HexEncoder(
                new StringSink(hexDigest)
            )
        )
    );

    return hexDigest;
}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        std::cerr << "Usage: " << argv[0] << " <file>" << std::endl;
        return 1;
    }

    try {
        std::cout << hashFile(argv[1]) << std::endl;
    } catch (const Exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
