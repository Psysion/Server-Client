from ConnectionHandler import *



def main():
    port = getPort()
    connection = ConnectionHandler(DEFAULT_IP, port)
    connection.start_server()
    connection.run()



if __name__ == "__main__":
    main()