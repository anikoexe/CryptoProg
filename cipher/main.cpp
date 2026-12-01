#include <iostream>
#include <fstream>
#include <string>
#include <stdexcept>

#include <cryptopp/cryptlib.h>
#include <cryptopp/modes.h>
#include <cryptopp/aes.h>
#include <cryptopp/des.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>
#include <cryptopp/osrng.h>
#include <cryptopp/files.h>

void deriveKeyFromPassword(const std::string& password, CryptoPP::byte* key, size_t key_len) {
    CryptoPP::PKCS12_PBKDF<CryptoPP::SHA256> pbkdf;
    const CryptoPP::byte salt[] = {'I', 'B', 'S', 'T', '_', 'S', 'A', 'L', 'T'};

    pbkdf.DeriveKey(
        key, key_len,
        0, // purpose byte
        reinterpret_cast<const CryptoPP::byte*>(password.data()), password.size(),
        salt, sizeof(salt),
        2048, // количество итераций
        0.0
    );
}

template <class CIPHER>
void encryptFile(const std::string& inFile, const std::string& outFile, const std::string& password) {
    CryptoPP::SecByteBlock key(CIPHER::DEFAULT_KEYLENGTH);
    deriveKeyFromPassword(password, key.BytePtr(), key.size());

    CryptoPP::AutoSeededRandomPool prng;
    CryptoPP::byte iv[CIPHER::BLOCKSIZE];
    prng.GenerateBlock(iv, sizeof(iv));

    std::ofstream out(outFile, std::ios::binary);
    if (!out) throw std::runtime_error("Не удалось открыть выходной файл для записи");
    out.write(reinterpret_cast<const char*>(iv), sizeof(iv));

    typename CryptoPP::CBC_Mode<CIPHER>::Encryption enc;
    enc.SetKeyWithIV(key.BytePtr(), key.size(), iv);

    CryptoPP::FileSource(inFile.c_str(), true,
        new CryptoPP::StreamTransformationFilter(enc,
            new CryptoPP::FileSink(out)
        )
    );
}

template <class CIPHER>
void decryptFile(const std::string& inFile, const std::string& outFile, const std::string& password) {
    CryptoPP::SecByteBlock key(CIPHER::DEFAULT_KEYLENGTH);
    deriveKeyFromPassword(password, key.BytePtr(), key.size());

    std::ifstream in(inFile, std::ios::binary);
    if (!in) throw std::runtime_error("Не удалось открыть входной файл для чтения");

    CryptoPP::byte iv[CIPHER::BLOCKSIZE];
    in.read(reinterpret_cast<char*>(iv), sizeof(iv));
    if (static_cast<size_t>(in.gcount()) != sizeof(iv)) {
        throw std::runtime_error("Файл поврежден (не удалось прочитать IV)");
    }

    typename CryptoPP::CBC_Mode<CIPHER>::Decryption dec;
    dec.SetKeyWithIV(key.BytePtr(), key.size(), iv);

    CryptoPP::FileSource(in, true,
        new CryptoPP::StreamTransformationFilter(dec,
            new CryptoPP::FileSink(outFile.c_str())
        )
    );
}

int main() {
    std::cout << "=== Программа блочного шифрования ===\n";

    std::cout << "Выберите алгоритм шифрования:\n"
              << " 1 - AES (размер блока 128 бит)\n"
              << " 2 - DES_EDE3 (размер блока 64 бита)\n"
              << "Ваш выбор: ";
    int algoChoice = 0;
    std::cin >> algoChoice;

    std::cout << "Выберите операцию:\n"
              << " 1 - Зашифровать\n"
              << " 2 - Расшифровать\n"
              << "Ваш выбор: ";
    int modeChoice = 0;
    std::cin >> modeChoice;

    std::string inFile, outFile, password;
    std::cout << "Введите имя входного файла: ";
    std::cin >> inFile;
    std::cout << "Введите имя выходного файла: ";
    std::cin >> outFile;
    std::cout << "Введите пароль: ";
    std::cin >> password;

    try {
        if (algoChoice == 1) { // AES
            if (modeChoice == 1) {
                encryptFile<CryptoPP::AES>(inFile, outFile, password);
                std::cout << "Файл успешно зашифрован (AES-CBC) -> " << outFile << "\n";
            } else if (modeChoice == 2) {
                decryptFile<CryptoPP::AES>(inFile, outFile, password);
                std::cout << "Файл успешно расшифрован (AES-CBC) -> " << outFile << "\n";
            } else {
                std::cerr << "Неверный выбор операции!\n";
            }
        } else if (algoChoice == 2) { // 3DES
            if (modeChoice == 1) {
                encryptFile<CryptoPP::DES_EDE3>(inFile, outFile, password);
                std::cout << "Файл успешно зашифрован (3DES-CBC) -> " << outFile << "\n";
            } else if (modeChoice == 2) {
                decryptFile<CryptoPP::DES_EDE3>(inFile, outFile, password);
                std::cout << "Файл успешно расшифрован (3DES-CBC) -> " << outFile << "\n";
            } else {
                std::cerr << "Неверный выбор операции!\n";
            }
        } else {
            std::cerr << "Неверный выбор алгоритма!\n";
        }
    } catch (const CryptoPP::InvalidCiphertext&) {
        std::cerr << "Ошибка: неверный пароль или файл повреждён (ошибка дополнения блока)!\n";
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Ошибка: " << e.what() << "\n";
        return 1;
    }

    return 0;
}
