toshi_code_search_server::install_linux_jemalloc!();

fn main() {
    toshi_code_search_server::allocator::init_allocator();
    std::process::exit(toshi_code_search_server::run());
}
