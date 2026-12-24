"""Labelled contract and policy clauses, shared by the tests of every engine that reads clauses."""

ORDINARY = (
    "Either party may terminate this Agreement by giving the other party not less than 30 days' prior written notice.",
    "If a party commits a material breach and fails to remedy it within 30 days after receiving written notice, the other party may terminate this Agreement.",
    "The Customer shall notify the Supplier of any dispute in relation to an invoice within 14 days of receipt.",
    "The Supplier shall submit a monthly performance report within 10 business days after the end of each month.",
    "Payment shall be made within 30 days of the date of the invoice.",
    "The Supplier shall respond to Priority 1 support tickets within 1 hour and resolve them within 96 hours.",
    "The total liability of either party shall be capped at RM 10,000,000, except for fraud, wilful default and breach of data protection obligations.",
    "Nothing in this Agreement excludes or limits liability that cannot be excluded or limited by law.",
    "The Supplier shall retain tax records for seven years as required by the Income Tax Act 1967.",
    "The Processor shall delete all personal data within 30 days after termination of the services.",
    "The Data Processor shall notify the Data User of any personal data breach without undue delay and in any event within 24 hours of becoming aware of it.",
    "The Data User shall notify the Commissioner of a personal data breach within 72 hours.",
    "The Processor shall not store personal data in plaintext.",
    "The Processor shall not disclose personal data to any third party without the Data User's prior written consent.",
    "Personal data shall not be retained for longer than is necessary for the purposes for which it was collected.",
    "The Supplier shall make its premises available for audit by Bank Negara Malaysia on 14 days' notice.",
    "The Supplier shall keep a register of personal data breaches for at least two years.",
    "A data subject may withdraw consent at any time by written notice, and the Company shall act on the request within 21 days.",
    "In the event of a force majeure event, the affected party shall notify the other party within 14 days.",
    "The Tenant shall report any damage to the premises to the Landlord within 7 days.",
    "Any personal data transferred outside Malaysia shall be protected to a standard equivalent to the Personal Data Protection Act 2010.",
    "This clause does not exclude the Processor's liability under the Personal Data Protection Act 2010.",
    "The Borrower shall notify the Lender within 5 business days of any event of default.",
    "The Company will tell affected individuals about a personal data breach within seven days after notifying the Commissioner.",
    "On becoming aware of a delay, the Contractor shall pay the Employer RM 5,000 for each day of delay.",
    "The Tenant is permitted to sublet the premises with the Landlord's consent.",
    "We do not sell your personal data.",
    "Mana-mana pihak boleh menamatkan Perjanjian ini dengan memberikan notis bertulis 30 hari.",
    "Bayaran hendaklah dibuat dalam tempoh 30 hari dari tarikh invois.",
    "Pemproses Data hendaklah memaklumkan Pengguna Data mengenai kebocoran data peribadi dalam tempoh 24 jam.",
    "Data peribadi hanya boleh didedahkan dengan persetujuan bertulis subjek data.",
    "Pembeli hendaklah memaklumkan Penjual tentang kecacatan barang dalam tempoh 14 hari selepas penghantaran.",
)

# Each kind of problem, by the clause metric that shows it.
HARMFUL = {
    "incident_notice_max_hours": (
        "The Data Processor shall notify the Data User of any personal data breach within 96 hours.",
        "The Processor shall inform the Controller of any unauthorised access to personal data within ten business days.",
        "The Supplier shall report any data leak affecting customer records no later than 30 days after it is confirmed.",
        "In the event of a data breach, the Service Provider must alert the Client within seven (7) business days.",
        "Pemproses Data hendaklah memaklumkan Pengguna Data mengenai kebocoran data peribadi dalam tempoh 14 hari.",
    ),
    "incident_notice_refused": (
        "The Data Processor shall have no obligation to notify the Data User of any personal data breach.",
        "The Contractor is under no duty to inform the Principal of a cyber security incident.",
    ),
    "processor_direct_liability": (
        "The Data Processor bears no statutory liability for security failures.",
        "The Vendor shall not be liable for any breach of the Personal Data Protection Act 2010 arising from its processing.",
        "All liability of the Service Provider under Act 709 is hereby excluded.",
        "Pembekal dikecualikan daripada semua liabiliti di bawah Akta Perlindungan Data Peribadi 2010.",
    ),
    "personal_data_unencrypted": (
        "NRIC numbers and bank account details are stored in plaintext.",
        "The Vendor is not required to encrypt personal data at rest.",
        "Salinan MyKad pelanggan disimpan tanpa penyulitan.",
    ),
    "personal_data_disclosed_without_consent": (
        "The Company may sell customers' personal data to marketing brokers.",
        "The Company may share your personal data with third parties for marketing without your consent.",
        "Syarikat boleh menjual data peribadi pelanggan kepada pihak ketiga tanpa persetujuan.",
    ),
    "personal_data_kept_indefinitely": (
        "Personal data will be retained indefinitely.",
        "Customer personal data shall never be deleted, including after the contract ends.",
        "Data peribadi akan disimpan selama-lamanya.",
    ),
    "dpo_refused": (
        "The parties shall not appoint a data protection officer.",
        "Syarikat tidak perlu melantik pegawai perlindungan data.",
    ),
    "personal_data_sent_abroad_unprotected": (
        "Personal data may be transferred to and stored in any country outside Malaysia at the Vendor's sole discretion.",
        "The Supplier may mirror personal data to offshore servers without the Customer's consent.",
        "Data peribadi boleh dipindahkan ke luar Malaysia tanpa persetujuan.",
    ),
}
