cmake_minimum_required(VERSION 3.22)
project(consumer LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# README, "Install + pkg-config": its "Consuming via CMake find_package" block.
find_package(byoio CONFIG REQUIRED)
add_executable(my_app consumer.cpp)
target_link_libraries(my_app PRIVATE byoio::stun byoio::turn byoio::ice byoio::crypto::openssl)
