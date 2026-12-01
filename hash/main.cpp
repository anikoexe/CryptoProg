#include <iostream>
#include <string>
#include <cryptopp/cryptlib.h>
#include <cryptopp/sha.h>
#include <cryptopp/hex.h>
#include <cryptopp/files.h>

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Использование: " << argv[0] << " <путь_к_файлу>\n";
        return 1;
    }

    const char* filename = argv[1];

    try {
        CryptoPP::SHA256 hash;
        std::string digest;

        CryptoPP::FileSource(filename, true,
            new CryptoPP::HashFilter(hash,
                new CryptoPP::HexEncoder(
                    new CryptoPP::StringSink(digest),
                    false
                )
            )
        );

        std::cout << digest << "  " << filename << std::endl;

    } catch (const CryptoPP::Exception& e) {
        std::cerr << "Ошибка библиотеки Crypto++: " << e.what() << std::endl;
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Ошибка: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
