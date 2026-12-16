# Практическая работа №4: Криптографические библиотеки

**Выполнил:** Серега (Serega-ops)

## Структура

  * **`hash/`** — хэширование файлов (алгоритм SHA-256).
  * **`cipher/`** — шифрование AES-CBC (ключ из пароля).

* * *

## 1\. Программа хэширования (`hash/`)

**Сборка:**

    cd hash
    make

**Запуск:**

    ./hash_prog test.txt

## 2\. Пример шифрования/расшифрования (cipher/)

**Сборка:**

    cd cipher
    make

**Зашифрование:**

    ./cipher -e test.txt encrypted.bin qwerty

**Расшифрование:**

    ./cipher -d encrypted.bin decrypted.txt qwerty
