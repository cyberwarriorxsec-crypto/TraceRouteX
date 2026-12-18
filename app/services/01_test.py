from email import policy
from email.parser import Parser

eml_file_path = r"E:\email-forensic-platform\Other's\test message for you.eml"
result_file_path = r"E:\email-forensic-platform\Other's\new_result001.txt"
#Store result 
with open(eml_file_path, "rb") as fp:
    msg = BytesParser(policy=policy.default).parse(fp)

with open(result_file_path, "w", encoding="utf-8") as output_file:
    print("Subject:", msg["subject"], file=output_file)
    print("From:", msg["from"], file=output_file)
    print("To:", msg["to"], file=output_file)
    print("Date:", msg["date"], file=output_file)

    body = msg.get_body(preferencelist=("plain", "html"))
    if body:
        print("\n--- Email Body ---", file=output_file)
        print(body.get_content(), file=output_file)


