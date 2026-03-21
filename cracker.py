import os
import hashlib
from rules import apply_rulesets, validations
import multiprocessing

wordlists = []
hashed_password = None

with os.scandir('wordlists') as files:
    for file in sorted(files, key=lambda f: f.stat().st_size):
        if file.is_file() and file.name.endswith('.txt'):
            wordlists.append(file)

rule_attack_wordlist = [file for file in wordlists if file.stat().st_size < 20000000] #  scanning all files will take a whlie this ensures variations of passwords can occur for files under 20mb

def dictionary_attack(password):
    if hashlib.md5(password.strip().encode()).hexdigest() == hashed_password:
        return password
                

def rule_attack(password):
    for variants in apply_rulesets(password):
        if hashlib.md5(variants.strip().encode()).hexdigest() == hashed_password:
            return variants
                    
def get_password(big_file):
    for files in big_file:
        print(f'{files.name}is being compared')
        with open(os.path.abspath(files), encoding='utf-8', errors='ignore') as file:
            for lines in file:
                yield lines.strip()

    
process = True

if __name__ == '__main__':
    user_input = input("""Please enter what something like the following to decode your hash
md5 482c811da5d5b4bc6d497ffa98491e38

>>>>    """).strip().split()

    validity, reason = validations(user_input)
    
    if not validity:
        print(f'Invalid input: {reason}')
        exit()

    hashed_password = user_input[1]

    with multiprocessing.Pool() as pool:
        print('===========================')
        print("Attempting dictionary attack...")
        print('===========================')

        result = next((r for r in pool.imap_unordered(dictionary_attack, get_password(wordlists), chunksize=10000) if r), None)

        if not result:
            print('===========================')
            print("Attempting rule attack...")
            print('===========================')
            result = next((r for r in pool.imap_unordered(rule_attack, get_password(rule_attack_wordlist), chunksize=10000) if r), None)

    if result:
        print(f'Password found: {result}')
    else:
        print('Password not found')
    
