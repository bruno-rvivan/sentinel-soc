from app.agent.agent import build_agent

def main():
    while True:
        agent = build_agent()
        query = input("Digite sua pergunta ou comando: ")
        if query.lower() in ("sair", "exit", "quit"):
            print("Encerrando o agente.")
            break
        response = agent.run(query, debug_mode=True)
        print("Resposta do agente:")
        print(response)