#include <nano/crypto_lib/random_pool.hpp>
#include <nano/lib/cli.hpp>
#include <nano/lib/errors.hpp>
#include <nano/lib/files.hpp>
#include <nano/lib/logging.hpp>
#include <nano/lib/memory.hpp>
#include <nano/lib/networks.hpp>
#include <nano/lib/rpcconfig.hpp>
#include <nano/lib/tomlconfig.hpp>
#include <nano/lib/utility.hpp>
#include <nano/lib/version.hpp>
#include <nano/lib/walletconfig.hpp>
#include <nano/lib/work.hpp>
#include <nano/nano_wallet/appearance.hpp>
#include <nano/nano_wallet/icon.hpp>
#include <nano/nano_wallet/splash_screen.hpp>
#include <nano/node/cli.hpp>
#include <nano/node/daemonconfig.hpp>
#include <nano/node/ipc/ipc_server.hpp>
#include <nano/node/json_handler.hpp>
#include <nano/node/node_rpc_config.hpp>
#include <nano/node/node_scope_guard.hpp>
#include <nano/node/openclwork.hpp>
#include <nano/node/peer_blocklist.hpp>
#include <nano/node/rpc_process.hpp>
#include <nano/node/wallet.hpp>
#include <nano/qt/qt.hpp>
#include <nano/rpc/rpc_host.hpp>
#include <nano/rpc/public_wallet_api.hpp>

#include <boost/format.hpp>
#include <boost/program_options.hpp>
#include <boost/property_tree/json_parser.hpp>
#include <boost/property_tree/ptree.hpp>

#include <QIcon>
#include <QPainter>
#include <algorithm>
#include <chrono>
#include <future>

using namespace std::chrono_literals;

namespace
{
QPixmap fastcoin_brand_image (bool splash)
{
	QPixmap image (splash ? 420 : 128, splash ? 200 : 128);
	image.fill (QColor ("#123047"));
	QPainter painter (&image);
	painter.setRenderHint (QPainter::TextAntialiasing);
	painter.setPen (Qt::white);
	QFont font = painter.font ();
	font.setBold (true);
	font.setPixelSize (splash ? 34 : 80);
	painter.setFont (font);
	painter.drawText (image.rect ().adjusted (0, 0, 0, splash ? -30 : 0), Qt::AlignCenter,
	splash ? QString ("Fastcoin Wallet %1").arg (nano::fastcoin_version) : QString ("F"));
	painter.end ();
	return image;
}
}

namespace nano
{
class wallet_daemon final
{
	nano::logger logger{ "wallet_daemon" };

public:
	void show_error (std::string const & message_a)
	{
		logger.critical (nano::log::type::daemon, "{}", message_a);

		QMessageBox message (QMessageBox::Critical, "Wallet startup error", message_a.c_str ());
		message.setModal (true);
		message.show ();
		message.exec ();
	}

	void show_help (std::string const & message_a)
	{
		QMessageBox message (QMessageBox::NoIcon, "Wallet help", "See the detailed text for launch options.");
		message.setStyleSheet ("QLabel {min-width: 450px}");
		message.setDetailedText (message_a.c_str ());
		message.show ();
		message.exec ();
	}

	int run_wallet (QApplication & application, int argc, char * const * argv, std::filesystem::path const & data_path, nano::node_flags const & flags)
	{
		nano::logger::initialize (nano::log_config::daemon_default (), data_path, flags.config_overrides);

		logger.info (nano::log::type::daemon_wallet, "Daemon started (wallet)");

		int result (0);
		nano_qt::eventloop_processor processor;
		boost::system::error_code error_chmod;
		std::filesystem::create_directories (data_path);
		nano::set_secure_perm_directory (data_path, error_chmod);
		auto fastcoin = nano::is_fastcoin_network (nano::get_active_network ());
		auto pixmap = fastcoin ? fastcoin_brand_image (true) : QPixmap (":/logo.png");
		auto * splash = new splash_screen (pixmap);
		splash->show ();
		QApplication::processEvents ();
		splash->showMessage (QSplashScreen::tr ("Remember to back up your wallet seed"), Qt::AlignBottom | Qt::AlignHCenter, fastcoin ? Qt::white : Qt::darkGray);
		QApplication::processEvents ();

		nano::network_params network_params{ nano::get_active_network () };
		nano::daemon_config config{ data_path, network_params };
		nano::wallet_config wallet_config;

		auto error = nano::read_node_config_toml (data_path, config, flags.config_overrides);
		if (!error)
		{
			error = nano::read_wallet_config (wallet_config, data_path);
		}
		if (!error)
		{
			error = nano::read_peer_blocklist_config (*config.node.peer_blocklist, data_path);
		}

		if (!error)
		{
			error = nano::flags_config_conflicts (flags, config.node);
		}

		if (!error)
		{
			nano::set_use_memory_pools (config.node.use_memory_pools);

			try
			{
				std::shared_ptr<nano_qt::wallet> gui;
				auto opencl = nano::opencl_work::create (config.opencl_enable, config.opencl, logger, config.node.network_params.work);
				nano::opencl_work_func_t opencl_work_func;
				if (opencl)
				{
					opencl_work_func = [&opencl] (nano::work_version const version_a, nano::root const & root_a, uint64_t difficulty_a, std::atomic<int> &) {
						return opencl->generate_work (version_a, root_a, difficulty_a);
					};
				}
				nano::work_pool work{ config.node.network_params.network, config.node.work_threads, config.node.pow_sleep_interval, opencl_work_func };
				// The ellipsis is appended as a code point since MSVC would decode it in the local code page inside the literal
				splash->show_status (QSplashScreen::tr ("Loading ledger, this may take a while") + QChar (0x2026));
				nano::node_scope_guard node{ construct_node (data_path, config.node, work, flags) };
				auto opened = nano::wallet::open_configured_wallet (node->wallets, wallet_config);
				if (!opened)
				{
					splash->hide ();
					show_error ("Unable to open wallet: " + opened.error ().get_message ());
					std::exit (1);
				}
				auto wallet = opened.value ();
				nano::write_wallet_config (wallet_config, data_path);
				node->start ();
				nano::ipc::ipc_server ipc (*node, config.rpc);

				std::unique_ptr<nano::rpc_process> rpc_process;
				std::unique_ptr<nano::rpc_host> rpc;
				std::unique_ptr<nano::rpc_host> public_wallet_api;
				bool const rpc_enabled = config.rpc_enable || flags.enable_rpc;
				nano::rpc_config rpc_config{ config.node.network_params.network };
				error = nano::read_rpc_config_toml (data_path, rpc_config, flags.rpc_config_overrides);
				if (error)
				{
					logger.critical (nano::log::type::daemon, "Error deserializing RPC config: {}", error.get_message ());
					splash->hide ();
					show_error (error.get_message ());
					std::exit (1);
				}
				if (rpc_enabled)
				{
					if (!config.rpc.child_process.enable)
					{
						// Launch rpc in-process
						logger.debug (nano::log::type::daemon, "Starting in-process RPC server on port {}", rpc_config.port);

						rpc = std::make_unique<nano::rpc_host> (rpc_config);
						rpc->start (std::make_unique<nano::inprocess_rpc_handler> (*node, ipc, config.rpc));
					}
					else
					{
						logger.warn (nano::log::type::daemon, "RPC is configured to run in a separate process, this is experimental and is not recommended for production use. Please consider using the in-process RPC instead.");

						logger.debug (nano::log::type::daemon, "Spawning RPC process with command: {}", config.rpc.child_process.rpc_path);

						rpc_process = std::make_unique<nano::rpc_process> (config.rpc, data_path, node->network_params.network.get_current_network_as_string (), logger);
					}
				}
				if (rpc_config.public_wallet_api.enable)
				{
					nano::rpc_config public_config{ config.node.network_params.network };
					public_config.address = rpc_config.public_wallet_api.address;
					public_config.port = rpc_config.public_wallet_api.port;
					public_config.enable_control = false;
					public_config.public_wallet_api_listener = true;
					public_config.max_json_depth = rpc_config.max_json_depth;
					public_config.max_request_size = std::min<uint64_t> (rpc_config.max_request_size, 1024 * 1024);
					public_config.rpc_process.io_threads = rpc_config.rpc_process.io_threads;
					public_wallet_api = std::make_unique<nano::rpc_host> (public_config);
					public_wallet_api->start (nano::make_public_wallet_api_handler (*node, ipc, config.rpc, rpc_config.public_wallet_api));
					logger.info (nano::log::type::daemon, "Public wallet API listening on [{}]:{}", public_config.address, public_wallet_api->listening_port ());
				}
				QObject::connect (&application, &QApplication::aboutToQuit, [&] () {
					ipc.stop ();
					node->stop ();
					if (rpc)
					{
						rpc->stop ();
					}
					if (public_wallet_api)
					{
						public_wallet_api->stop ();
					}
					if (rpc_process)
					{
						rpc_process->stop ();
					}
				});
				QApplication::postEvent (&processor, new nano_qt::eventloop_event ([&] () {
					gui = std::make_shared<nano_qt::wallet> (application, processor, *node, wallet, wallet_config.account);
					// Kept in the config, which is written on exit
					gui->selection_observer = [&] (nano::wallet_id const & id, nano::account const & account) {
						wallet_config.wallet = id;
						wallet_config.account = account;
					};
					splash->close ();
					gui->start ();
					gui->client_window->show ();
				}));
				result = QApplication::exec ();
			}
			catch (std::exception const & e)
			{
				splash->hide ();
				show_error ("Error initializing node: " + std::string (e.what ()));
			}
			nano::write_wallet_config (wallet_config, data_path);
		}
		else
		{
			splash->hide ();
			show_error ("Error deserializing config: " + error.get_message ());
		}

		logger.info (nano::log::type::daemon_wallet, "Daemon exiting (wallet)");

		return result;
	}

private:
	// Constructs the node off the GUI thread so the splash screen keeps painting while the ledger loads
	std::shared_ptr<nano::node> construct_node (std::filesystem::path const & data_path, nano::node_config const & config, nano::work_pool & work, nano::node_flags const & flags)
	{
		auto future = std::async (std::launch::async, [&] {
			return std::make_shared<nano::node> (data_path, config, work, flags);
		});
		// A nested event loop rather than processEvents polling, so Qt hands a quit request from the OS to this loop instead of letting AppKit call exit ()
		QEventLoop loop;
		QTimer poll;
		QObject::connect (&poll, &QTimer::timeout, [&] {
			if (future.wait_for (0s) == std::future_status::ready)
			{
				loop.quit ();
			}
		});
		poll.start (50ms);
		loop.exec ();
		if (future.wait_for (0s) != std::future_status::ready)
		{
			// The node cannot be cancelled mid-construction and the process cannot unwind under it, so it ends right here
			logger.info (nano::log::type::daemon_wallet, "Quit requested while the node was loading, exiting");
			nano::logger::flush ();
			std::_Exit (0);
		}
		return future.get ();
	}
};
}

int main (int argc, char * const * argv)
{
	nano::set_umask (); // Make sure the process umask is set before any files are created
	nano::initialize_file_descriptor_limit ();
	nano::logger::initialize (nano::log_config::cli_default ());

	nano::node_singleton_memory_pool_purge_guard memory_pool_cleanup_guard;

	QApplication application (argc, const_cast<char **> (argv));
	nano::set_application_icon (application);
	nano::set_application_appearance (application);

	nano::wallet_daemon daemon;

	try
	{
		boost::program_options::options_description description ("Command line options");
		// clang-format off
		description.add_options()
			("help", "Print out options")
			("config", boost::program_options::value<std::vector<nano::config_key_value_pair>>()->multitoken(), "Pass configuration values. This takes precedence over any values in the node configuration file. This option can be repeated multiple times.")
			("rpcconfig", boost::program_options::value<std::vector<nano::config_key_value_pair>>()->multitoken(), "Pass RPC configuration values. This takes precedence over any values in the RPC configuration file. This option can be repeated multiple times.");
		nano::add_node_flag_options (description);
		nano::add_node_options (description);
		// clang-format on
		boost::program_options::variables_map vm;
		try
		{
			boost::program_options::store (boost::program_options::parse_command_line (argc, argv, description), vm);
		}
		catch (boost::program_options::error const & err)
		{
			daemon.show_error (err.what ());
			return 1;
		}
		boost::program_options::notify (vm);
		int result (0);
		auto network (vm.find ("network"));
		if (network != vm.end ())
		{
			auto parsed = nano::parse_network (network->second.as<std::string> ());
			if (!parsed)
			{
				daemon.show_error ("Invalid network. Fastcoin profiles are fastcoin, fastcoin-test and fastcoin-dev. Nano profiles are live, test, beta and dev.");
				std::exit (1);
			}
			nano::set_active_network (parsed.value ());
		}
		else
		{
			nano::set_active_network (nano::network_type::fastcoin_test_network);
		}
		if (nano::is_fastcoin_network (nano::get_active_network ()))
		{
			application.setApplicationDisplayName ("Fastcoin Wallet");
			application.setApplicationVersion (nano::fastcoin_version);
			application.setWindowIcon (QIcon (fastcoin_brand_image (false)));
		}

		auto ec = nano::handle_node_options (vm);
		if (ec == nano::error_cli::unknown_command)
		{
			if (vm.count ("help") != 0)
			{
				std::ostringstream outstream;
				description.print (outstream);
				std::string helpstring = outstream.str ();
				daemon.show_help (helpstring);
				return 1;
			}
			else
			{
				try
				{
					std::filesystem::path data_path;
					if (vm.count ("data_path"))
					{
						auto name (vm["data_path"].as<std::string> ());
						data_path = std::filesystem::path (name);
					}
					else
					{
						data_path = nano::working_path ();
					}
					nano::node_flags flags;
					nano::update_flags (flags, vm);
					result = daemon.run_wallet (application, argc, argv, data_path, flags);
				}
				catch (std::exception const & e)
				{
					daemon.show_error (boost::str (boost::format ("Exception while running wallet: %1%") % e.what ()));
				}
				catch (...)
				{
					daemon.show_error ("Unknown exception while running wallet");
				}
			}
		}
		else if (ec)
		{
			result = 1;
		}
		return result;
	}
	catch (std::exception const & e)
	{
		daemon.show_error (boost::str (boost::format ("Exception while initializing %1%") % e.what ()));
	}
	catch (...)
	{
		daemon.show_error (boost::str (boost::format ("Unknown exception while initializing")));
	}
	return 1;
}
