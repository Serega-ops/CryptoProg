#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>
#include <cryptopp/filters.h>
#include <cryptopp/files.h>
#include <cryptopp/osrng.h>
#include <iostream>
#include <fstream>
#include <string>

using namespace CryptoPP;

const int SALT_SIZE = 16;
const int ITERATIONS = 100000;

void encryptFile(const std::string& inFile, const std::string& outFile, const std::string& password) {
    AutoSeededRandomPool rng;
    byte salt[SALT_SIZE];
    byte iv[AES::BLOCKSIZE];
    rng.GenerateBlock(salt, sizeof(salt));
    rng.GenerateBlock(iv, sizeof(iv));

    byte key[AES::DEFAULT_KEYLENGTH];
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf;
    pbkdf.DeriveKey(key, sizeof(key), 0,
        (const byte*)password.data(), password.size(),
        salt, sizeof(salt),
        ITERATIONS);

    std::ofstream out(outFile, std::ios::binary | std::ios::trunc);
    out.write((char*)salt, sizeof(salt));
    out.write((char*)iv, sizeof(iv));
    out.close();

    CBC_Mode<AES>::Encryption enc;
    enc.SetKeyWithIV(key, sizeof(key), iv);

    std::ifstream inStream(inFile, std::ios::binary);
    std::ofstream outStream(outFile, std::ios::binary | std::ios::app);
    FileSource(inStream, true,
        new StreamTransformationFilter(enc,
            new FileSink(outStream)
        )
    );
}

void decryptFile(const std::string& inFile, const std::string& outFile, const std::string& password) {
    std::ifstream in(inFile, std::ios::binary);
    byte salt[SALT_SIZE];
    byte iv[AES::BLOCKSIZE];
    in.read((char*)salt, sizeof(salt));
    in.read((char*)iv, sizeof(iv));
    in.close();

    byte key[AES::DEFAULT_KEYLENGTH];
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf;
    pbkdf.DeriveKey(key, sizeof(key), 0,
        (const byte*)password.data(), password.size(),
        salt, sizeof(salt),
        ITERATIONS);

    CBC_Mode<AES>::Decryption dec;
    dec.SetKeyWithIV(key, sizeof(key), iv);

    std::ifstream inStream(inFile, std::ios::binary);
    inStream.seekg(SALT_SIZE + AES::BLOCKSIZE, std::ios::beg);

    std::ofstream outStream(outFile, std::ios::binary | std::ios::trunc);
    FileSource(inStream, true,
        new StreamTransformationFilter(dec,
            new FileSink(outStream)
        )
    );
}

int main(int argc, char* argv[]) {
    if (argc != 5) {
        std::cerr << "Usage: " << argv[0] << " -e|-d <in> <out> <password>" << std::endl;
        return 1;
    }

    std::string mode = argv[1];
    std::string inFile = argv[2];
    std::string outFile = argv[3];
    std::string password = argv[4];

    try {
        if (mode == "-e") {
            encryptFile(inFile, outFile, password);
        } else if (mode == "-d") {
            decryptFile(inFile, outFile, password);
        } else {
            std::cerr << "Unknown mode: " << mode << std::endl;
            return 1;
        }
    } catch (const Exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
